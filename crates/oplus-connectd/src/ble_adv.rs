//! BlueZ BLE Cross-Wakeup Advertiser (`org.bluez.LEAdvertisement1` via `zbus`).
//!
//! Broadcasts OPPO/OnePlus O+ Connect's `CrossWakeupPacket` on BLE Service UUID `FD70`
//! and Manufacturer ID `0x079A` (OPPO) so a paired ColorOS 17 phone automatically wakes up
//! its `com.heytap.accessory` service and reconnects over LAN without manual tapping.
//!
//! Wire format reverse-engineered from `O+Connect Service` (`CrossWakeupPacket::serialize`
//! + `Element::serialize` + `build_standard_advertise_data`):
//!   - Header byte: `0x00` (version 0 in high nibble)
//!   - Element(tag=0x01, len=6): `[(6 << 4) | 0x01, pdid[0..6]]` (PC device ID)
//!   - Element(tag=0x03, len=1): `[(1 << 4) | 0x03, 0x0B]`       (device type = 11 / Mac)
//!   - Element(tag=0x17, len=3): `[0x80 | 3, 0x17, ad[0..3]]`    (3-byte OPPO account digest)

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{info, warn};
use zbus::zvariant::{ObjectPath, OwnedValue, Value};

const ADV_OBJ_PATH: &str = "/org/oplus/connect/ble_adv0";
const OPPO_SERVICE_UUID: &str = "0000fd70-0000-1000-8000-00805f9b34fb";
const OPPO_MANUFACTURER_ID: u16 = 0x079A;

/// Serialize an OPPO SDP BLE TLV `Element` matching `discovery::sdp::element::Element::serialize`.
fn push_ble_element(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    let len = value.len() as u8;
    if tag > 0x0F {
        out.push(0x80 | len);
        out.push(tag);
    } else {
        out.push((len << 4) | (tag & 0x0F));
    }
    out.extend_from_slice(value);
}

/// Build the exact 15-byte `CrossWakeupPacket` payload (`[header=0x00] + 3 Elements`).
pub fn build_cross_wakeup_payload(local_pdid: [u8; 6], account_digest_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(0x00); // common header, version = 0
    push_ble_element(&mut out, 0x01, &local_pdid);
    push_ble_element(&mut out, 0x03, &[11u8]); // DT = 11 (macOS / PC)
    let ad_bytes = hex::decode(account_digest_hex.trim())
        .ok()
        .filter(|b| !b.is_empty() && b.len() <= 6)
        .unwrap_or_else(|| vec![0x00, 0x00, 0x00]);
    push_ble_element(&mut out, 0x17, &ad_bytes);
    out
}

/// Read the user's "Auto connect" (`Automaticdeviceconnection`) toggle from Electron's `config.json`.
pub fn is_auto_connect_enabled() -> bool {
    let home = match std::env::var("HOME") {
        Ok(h) => h,
        Err(_) => return true,
    };
    let path = format!("{home}/.config/oplus-connect-linux-electron/config.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(_) => return true,
    };
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(j) => j,
        Err(_) => return true,
    };
    v.get("Automaticdeviceconnection")
        .and_then(|x| x.as_bool())
        .unwrap_or(true)
}

struct OplusBleAdvertisement {
    payload: Vec<u8>,
}

#[zbus::interface(name = "org.bluez.LEAdvertisement1")]
impl OplusBleAdvertisement {
    #[zbus(property, name = "Type")]
    fn adv_type(&self) -> String {
        "peripheral".to_string()
    }

    #[zbus(property, name = "ServiceUUIDs")]
    fn service_uuids(&self) -> Vec<String> {
        vec![OPPO_SERVICE_UUID.to_string()]
    }

    #[zbus(property, name = "ServiceData")]
    fn service_data(&self) -> HashMap<String, OwnedValue> {
        let mut m = HashMap::new();
        if let Ok(v) = OwnedValue::try_from(Value::from(self.payload.clone())) {
            m.insert(OPPO_SERVICE_UUID.to_string(), v);
        }
        m
    }

    #[zbus(property, name = "ManufacturerData")]
    fn manufacturer_data(&self) -> HashMap<u16, OwnedValue> {
        let mut m = HashMap::new();
        if let Ok(v) = OwnedValue::try_from(Value::from(self.payload.clone())) {
            m.insert(OPPO_MANUFACTURER_ID, v);
        }
        m
    }

    fn release(&self) {
        info!("BLE Cross-Wakeup advertisement released by BlueZ");
    }
}

/// Background task that advertises OPPO's BLE Cross-Wakeup beacon on `hci0` while disconnected
/// (and "Auto connect" is enabled), and unregisters it whenever the phone is connected.
pub async fn run_ble_wakeup_advertiser(
    device_store: crate::SharedStore,
    is_connected: Arc<AtomicBool>,
) {
    let conn = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            warn!("BLE Cross-Wakeup: system D-Bus unavailable ({e}); skipping BLE advertising");
            return;
        }
    };

    let mut active_payload: Option<Vec<u8>> = None;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(4));

    loop {
        tick.tick().await;
        let should_adv = !is_connected.load(Ordering::SeqCst) && is_auto_connect_enabled();
        let target_ad: Option<String> = if should_adv {
            let st = device_store.read().await;
            st.devices
                .values()
                .find(|d| !d.account_digest.is_empty())
                .map(|d| d.account_digest.clone())
                .or_else(|| st.devices.values().next().map(|_| "000000".to_string()))
        } else {
            None
        };

        let desired_payload = target_ad.map(|ad| {
            build_cross_wakeup_payload([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], &ad)
        });

        if desired_payload == active_payload {
            continue;
        }

        // Unregister existing advertisement if any
        if active_payload.is_some() {
            if let Ok(path) = ObjectPath::try_from(ADV_OBJ_PATH) {
                let _ = conn
                    .call_method(
                        Some("org.bluez"),
                        "/org/bluez/hci0",
                        Some("org.bluez.LEAdvertisingManager1"),
                        "UnregisterAdvertisement",
                        &(path,),
                    )
                    .await;
            }
            let _ = conn
                .object_server()
                .remove::<OplusBleAdvertisement, _>(ADV_OBJ_PATH)
                .await;
            active_payload = None;
            info!("BLE Cross-Wakeup: stopped advertising");
        }

        // Register new advertisement if disconnected + paired + auto-connect enabled
        if let Some(payload) = desired_payload {
            let adv = OplusBleAdvertisement {
                payload: payload.clone(),
            };
            if let Err(e) = conn.object_server().at(ADV_OBJ_PATH, adv).await {
                warn!("BLE Cross-Wakeup: failed to export D-Bus object: {e}");
                continue;
            }
            let path = ObjectPath::try_from(ADV_OBJ_PATH).unwrap();
            let opts: HashMap<&str, Value<'_>> = HashMap::new();
            match conn
                .call_method(
                    Some("org.bluez"),
                    "/org/bluez/hci0",
                    Some("org.bluez.LEAdvertisingManager1"),
                    "RegisterAdvertisement",
                    &(path, opts),
                )
                .await
            {
                Ok(_) => {
                    info!(
                        "BLE Cross-Wakeup: advertising on BlueZ hci0 (UUID=FD70, Mfg=0x079A, {}B: {})",
                        payload.len(),
                        hex::encode(&payload)
                    );
                    active_payload = Some(payload);
                }
                Err(e) => {
                    warn!("BLE Cross-Wakeup: BlueZ RegisterAdvertisement failed ({e}) — LAN auto-reconnect remains active");
                    let _ = conn
                        .object_server()
                        .remove::<OplusBleAdvertisement, _>(ADV_OBJ_PATH)
                        .await;
                }
            }
        }
    }
}
