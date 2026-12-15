//! Active LAN (mDNS/DNS-SD + LanSdp + SCP probe) and BlueZ BLE Central discovery
//! with TTL staleness eviction (`agent_found` / `agent_lost`) and SCP connection
//! collision tie-breaking.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, info, warn};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

pub const OPPO_MANUFACTURER_ID: u16 = 0x079A;
pub const OPPO_FD70_UUID: &str = "0000fd70-0000-1000-8000-00805f9b34fb";
pub const OPPO_FCC0_UUID: &str = "0000fcc0-0000-1000-8000-00805f9b34fb";
pub const DEFAULT_SCP_PORT: u16 = 10152;
pub const AGENT_TTL: Duration = Duration::from_secs(18);
const LOCAL_PDID: &str = "001122334455";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredAgent {
    pub device_id: String,
    pub device_name: String,
    pub model_id: String,
    pub ip: String,
    pub port: u16,
    pub ble_mac: String,
    pub account_digest: String,
    pub device_type: u8,
    pub source: String,
    pub paired: bool,
    pub rssi: i16,
}

#[derive(Debug, Clone)]
struct TrackedAgent {
    agent: DiscoveredAgent,
    last_seen: Instant,
    last_emitted: Instant,
}

#[derive(Debug, Default)]
pub struct DiscoveryRegistry {
    agents: HashMap<String, TrackedAgent>,
}

pub type SharedDiscovery = Arc<RwLock<DiscoveryRegistry>>;

impl DiscoveryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Upsert a discovered agent, merging LAN and BLE attributes for the same `device_id`.
    /// Returns an `agent_found` NDJSON line if the agent is new, changed, or due for a refresh.
    pub fn upsert(&mut self, mut incoming: DiscoveredAgent, now: Instant) -> Option<String> {
        incoming.device_id = incoming.device_id.trim().to_uppercase();
        if incoming.device_id.is_empty() || incoming.device_id == LOCAL_PDID {
            return None;
        }
        if incoming.port == 0 {
            incoming.port = DEFAULT_SCP_PORT;
        }
        if incoming.device_type == 0 {
            incoming.device_type = 1;
        }

        let key = incoming.device_id.clone();
        if let Some(existing) = self.agents.get_mut(&key) {
            let mut merged = existing.agent.clone();
            if !incoming.device_name.is_empty() {
                merged.device_name = incoming.device_name;
            }
            if !incoming.model_id.is_empty() {
                merged.model_id = incoming.model_id;
            }
            if !incoming.ip.is_empty() {
                merged.ip = incoming.ip;
            }
            if incoming.port != 0 {
                merged.port = incoming.port;
            }
            if !incoming.ble_mac.is_empty() {
                merged.ble_mac = incoming.ble_mac;
            }
            if !incoming.account_digest.is_empty() {
                merged.account_digest = incoming.account_digest;
            }
            if incoming.paired {
                merged.paired = true;
            }
            if incoming.rssi != 0 {
                merged.rssi = incoming.rssi;
            }
            if !incoming.source.is_empty() {
                // Prefer LAN source when IP is known
                if incoming.source != "ble" || merged.ip.is_empty() {
                    merged.source = incoming.source;
                }
            }

            let changed = merged != existing.agent;
            let refresh_due = now.duration_since(existing.last_emitted) >= Duration::from_secs(10);
            existing.agent = merged;
            existing.last_seen = now;
            if changed || refresh_due {
                existing.last_emitted = now;
                return Some(format_agent_found(&existing.agent));
            }
            return None;
        }

        let json = format_agent_found(&incoming);
        self.agents.insert(
            key,
            TrackedAgent {
                agent: incoming,
                last_seen: now,
                last_emitted: now,
            },
        );
        Some(json)
    }

    /// Evict agents not refreshed within `AGENT_TTL` and return `agent_lost` NDJSON lines.
    pub fn evict_stale(&mut self, now: Instant) -> Vec<String> {
        let stale_keys: Vec<String> = self
            .agents
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.last_seen) >= AGENT_TTL)
            .map(|(k, _)| k.clone())
            .collect();

        let mut lost_events = Vec::with_capacity(stale_keys.len());
        for key in stale_keys {
            if let Some(removed) = self.agents.remove(&key) {
                lost_events.push(format_agent_lost(&removed.agent));
            }
        }
        lost_events
    }

    /// Snapshot all currently live agents as `agent_found` NDJSON lines (for newly connected UI clients).
    pub fn snapshot_found_events(&self) -> Vec<String> {
        self.agents
            .values()
            .map(|e| format_agent_found(&e.agent))
            .collect()
    }

    /// Resolve a device ID or IP to `(ip, port)`.
    pub fn resolve_target(&self, query: &str) -> Option<(String, u16)> {
        let q_upper = query.trim().to_uppercase();
        if let Some(entry) = self.agents.get(&q_upper) {
            if !entry.agent.ip.is_empty() {
                return Some((entry.agent.ip.clone(), entry.agent.port));
            }
        }
        self.agents
            .values()
            .find(|e| e.agent.ip == query.trim())
            .map(|e| (e.agent.ip.clone(), e.agent.port))
    }
}

pub fn format_agent_found(a: &DiscoveredAgent) -> String {
    let connect_address = if a.ip.is_empty() {
        String::new()
    } else {
        format!("{}:{}", a.ip, a.port)
    };
    serde_json::json!({
        "event": "agent_found",
        "protcol_device_id": a.device_id,
        "device_id": a.device_id,
        "device_name": a.device_name,
        "model_id": a.model_id,
        "connect_address": connect_address,
        "ip": a.ip,
        "port": a.port,
        "ble_mac": a.ble_mac,
        "account_digest": a.account_digest,
        "device_type": a.device_type,
        "source": a.source,
        "paired": a.paired,
        "is_same_account": a.paired,
        "rssi": a.rssi,
    })
    .to_string()
}

pub fn format_agent_lost(a: &DiscoveredAgent) -> String {
    serde_json::json!({
        "event": "agent_lost",
        "protcol_device_id": a.device_id,
        "device_id": a.device_id,
        "ip": a.ip,
    })
    .to_string()
}

/// Deduplicates concurrent outbound SCP `connect` attempts to the same IP or device ID,
/// preventing `accept connection conflict` on the phone.
#[derive(Debug, Default)]
pub struct ConnectCoordinator {
    in_flight: Mutex<HashSet<String>>,
}

pub struct ConnectLease {
    coord: Arc<ConnectCoordinator>,
    keys: Vec<String>,
}

impl Drop for ConnectLease {
    fn drop(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        if let Ok(mut guard) = self.coord.in_flight.lock() {
            for k in &keys {
                guard.remove(k);
            }
        }
    }
}

impl ConnectCoordinator {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Try to acquire a lease for `(ip, device_id)`.
    /// Returns `None` if already connected or another connect attempt for the same IP/PDID is in-flight.
    pub async fn try_acquire(
        self: &Arc<Self>,
        is_connected: &AtomicBool,
        ip: &str,
        device_id: &str,
    ) -> Option<ConnectLease> {
        if is_connected.load(Ordering::SeqCst) {
            return None;
        }
        let mut keys = Vec::new();
        let ip_norm = ip.trim().to_string();
        if !ip_norm.is_empty() {
            keys.push(format!("ip:{ip_norm}"));
        }
        let pdid_norm = device_id.trim().to_uppercase();
        if !pdid_norm.is_empty() {
            keys.push(format!("pdid:{pdid_norm}"));
        }
        if keys.is_empty() {
            return None;
        }

        let mut guard = self.in_flight.lock().ok()?;
        if keys.iter().any(|k| guard.contains(k)) {
            return None;
        }
        for k in &keys {
            guard.insert(k.clone());
        }
        Some(ConnectLease {
            coord: self.clone(),
            keys,
        })
    }
}

/// Parsed OPPO BLE TLV payload (`ble_adv.rs` wire format).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OppoBleBeacon {
    pub pdid: Option<String>,
    pub device_type: Option<u8>,
    pub account_digest: Option<String>,
}

/// Parse an OPPO BLE `CrossWakeupPacket` / SDP TLV payload:
/// `[header_byte] + Element*` where:
/// - if `b0 & 0x80 != 0`: `len = b0 & 0x7F`, `tag = next_byte`, `val = next len bytes`
/// - else: `len = (b0 >> 4) & 0x07`, `tag = b0 & 0x0F`, `val = next len bytes`
pub fn parse_oppo_ble_tlv(data: &[u8]) -> Option<OppoBleBeacon> {
    if data.len() < 3 {
        return None;
    }
    let mut out = OppoBleBeacon::default();
    let mut i = 1; // skip header byte (version 0)
    while i < data.len() {
        let b0 = data[i];
        i += 1;
        let (tag, len) = if (b0 & 0x80) != 0 {
            let len = (b0 & 0x7F) as usize;
            if i >= data.len() {
                break;
            }
            let tag = data[i];
            i += 1;
            (tag, len)
        } else {
            let len = ((b0 >> 4) & 0x0F) as usize;
            let tag = b0 & 0x0F;
            (tag, len)
        };
        if i + len > data.len() {
            break;
        }
        let val = &data[i..i + len];
        i += len;
        match tag {
            0x01 if len == 6 => out.pdid = Some(hex::encode(val).to_uppercase()),
            0x03 if len == 1 => out.device_type = Some(val[0]),
            0x17 if !val.is_empty() && len <= 6 => {
                out.account_digest = Some(hex::encode(val).to_uppercase())
            }
            _ => {}
        }
    }
    if out.pdid.is_some() || out.account_digest.is_some() {
        Some(out)
    } else {
        None
    }
}

/// Parse a resolved `avahi-browse -a -t -r -p` line (`=...`).
/// Explicitly ignores `_adb-tls-connect._tcp` and other non-O+ Connect services.
pub fn parse_avahi_line(line: &str) -> Option<DiscoveredAgent> {
    if !line.starts_with("=;") {
        return None;
    }
    let parts: Vec<&str> = line.split(';').collect();
    if parts.len() < 9 {
        return None;
    }
    let proto = parts[2];
    if proto != "IPv4" {
        return None;
    }
    let instance = parts[3].trim();
    let service_type = parts[4].trim().to_lowercase();
    let ip = parts[7].trim();
    let port: u16 = parts[8].trim().parse().ok()?;

    // Never rely on Wireless ADB mDNS
    if service_type.contains("_adb-tls") || service_type.contains("_adb.") {
        return None;
    }
    if ip.is_empty() || ip == "127.0.0.1" {
        return None;
    }

    // Match O+ Connect / OPPO / HeyTap / SCP / OShare service types only
    let is_oplus_service = service_type.contains("oplus")
        || service_type.contains("heytap")
        || service_type.contains("oshare")
        || service_type.contains("_scp.")
        || service_type.contains("oppo")
        || service_type.contains("oneplus");
    if !is_oplus_service {
        return None;
    }

    let txt = parts.get(9).copied().unwrap_or("");
    let mut device_id = String::new();
    let mut device_name = instance.to_string();
    let mut model_id = String::new();
    let mut account_digest = String::new();
    for token in txt.split('"') {
        let t = token.trim();
        if let Some(v) = t.strip_prefix("pdid=").or_else(|| t.strip_prefix("PDID=")) {
            device_id = v.trim().to_uppercase();
        } else if let Some(v) = t.strip_prefix("dn=").or_else(|| t.strip_prefix("DN=")).or_else(|| t.strip_prefix("name=")) {
            if !v.trim().is_empty() {
                device_name = v.trim().to_string();
            }
        } else if let Some(v) = t.strip_prefix("ad=").or_else(|| t.strip_prefix("AD=")) {
            account_digest = v.trim().to_uppercase();
        } else if let Some(v) = t.strip_prefix("model=").or_else(|| t.strip_prefix("MID=")) {
            model_id = v.trim().to_string();
        }
    }
    if device_id.is_empty() {
        device_id = format!("MDNS_{}", ip.replace('.', "_"));
    }

    Some(DiscoveredAgent {
        device_id,
        device_name,
        model_id,
        ip: ip.to_string(),
        port: if port == 0 { DEFAULT_SCP_PORT } else { port },
        ble_mac: String::new(),
        account_digest,
        device_type: 1,
        source: "mdns".to_string(),
        paired: false,
        rssi: 0,
    })
}

/// Record a LanSdp UDP/TCP beacon into the discovery registry and emit `agent_found`.
pub async fn record_lan_sdp_beacon(
    registry: &SharedDiscovery,
    databus_tx: &broadcast::Sender<String>,
    device_store: &crate::SharedStore,
    peer_ip: &str,
    pdid: &str,
    dn: Option<&str>,
    ad: Option<&str>,
    csp: Option<u16>,
    dt: Option<u8>,
) {
    let pdid_upper = pdid.trim().to_uppercase();
    if pdid_upper.is_empty() || pdid_upper == LOCAL_PDID {
        return;
    }
    let (paired, stored_name, stored_model, stored_ad) = {
        let st = device_store.read().await;
        if let Some(d) = st.devices.get(&pdid_upper) {
            (
                true,
                d.device_name.clone(),
                d.model_id.clone(),
                d.account_digest.clone(),
            )
        } else {
            (false, String::new(), String::new(), String::new())
        }
    };
    let agent = DiscoveredAgent {
        device_id: pdid_upper,
        device_name: dn
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or(stored_name),
        model_id: stored_model,
        ip: peer_ip.to_string(),
        port: csp.unwrap_or(DEFAULT_SCP_PORT),
        ble_mac: String::new(),
        account_digest: ad
            .filter(|s| !s.is_empty())
            .map(|s| s.to_uppercase())
            .unwrap_or(stored_ad),
        device_type: dt.unwrap_or(1),
        source: "lansdp".to_string(),
        paired,
        rssi: 0,
    };
    let ev = {
        let mut reg = registry.write().await;
        reg.upsert(agent, Instant::now())
    };
    if let Some(json) = ev {
        info!("Discovery: {json}");
        let _ = databus_tx.send(json);
    }
}

/// Background task: runs LAN mDNS browser, paired LAN SCP reachability probe,
/// BlueZ BLE Central scanner, and TTL staleness eviction loop.
pub async fn run_discovery_engine(
    registry: SharedDiscovery,
    databus_tx: broadcast::Sender<String>,
    device_store: crate::SharedStore,
    scp_port: u16,
) {
    let reg_evict = registry.clone();
    let tx_evict = databus_tx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3));
        loop {
            tick.tick().await;
            let lost = {
                let mut reg = reg_evict.write().await;
                reg.evict_stale(Instant::now())
            };
            for json in lost {
                info!("Discovery: {json}");
                let _ = tx_evict.send(json);
            }
        }
    });

    let reg_mdns = registry.clone();
    let tx_mdns = databus_tx.clone();
    let st_mdns = device_store.clone();
    tokio::spawn(async move {
        run_lan_mdns_and_probe_loop(reg_mdns, tx_mdns, st_mdns, scp_port).await;
    });

    let reg_ble = registry.clone();
    let tx_ble = databus_tx.clone();
    let st_ble = device_store.clone();
    tokio::spawn(async move {
        run_ble_central_scanner(reg_ble, tx_ble, st_ble).await;
    });
}

async fn run_lan_mdns_and_probe_loop(
    registry: SharedDiscovery,
    databus_tx: broadcast::Sender<String>,
    device_store: crate::SharedStore,
    scp_port: u16,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(6));
    loop {
        tick.tick().await;

        // 1) Active LAN mDNS/DNS-SD browse (non-ADB O+ Connect services)
        if let Ok(Ok(output)) = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::process::Command::new("avahi-browse")
                .args(["-a", "-t", "-r", "-p"])
                .output(),
        )
        .await
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    if let Some(mut agent) = parse_avahi_line(line) {
                        {
                            let st = device_store.read().await;
                            if let Some(d) = st.devices.get(&agent.device_id) {
                                agent.paired = true;
                                if agent.model_id.is_empty() {
                                    agent.model_id = d.model_id.clone();
                                }
                                if agent.account_digest.is_empty() {
                                    agent.account_digest = d.account_digest.clone();
                                }
                            }
                        }
                        let ev = {
                            let mut reg = registry.write().await;
                            reg.upsert(agent, Instant::now())
                        };
                        if let Some(json) = ev {
                            info!("Discovery: {json}");
                            let _ = databus_tx.send(json);
                        }
                    }
                }
            }
        }

        // 2) Paired LAN SCP reachability probe (10152 / 10150) — no ADB required
        let paired_devs = {
            let st = device_store.read().await;
            st.devices.values().cloned().collect::<Vec<_>>()
        };
        for dev in paired_devs {
            let target_ip = if !dev.last_lan_ip.is_empty() {
                dev.last_lan_ip.clone()
            } else if !dev.last_ip.is_empty() && !dev.last_ip.starts_with("172.31.") {
                dev.last_ip.clone()
            } else {
                continue;
            };
            let reachable = tokio::time::timeout(
                Duration::from_millis(500),
                TcpStream::connect((target_ip.as_str(), scp_port)),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);

            if reachable {
                let agent = DiscoveredAgent {
                    device_id: dev.device_id.clone(),
                    device_name: dev.device_name.clone(),
                    model_id: dev.model_id.clone(),
                    ip: target_ip,
                    port: scp_port,
                    ble_mac: String::new(),
                    account_digest: dev.account_digest.clone(),
                    device_type: 1,
                    source: "lansdp".to_string(),
                    paired: true,
                    rssi: 0,
                };
                let ev = {
                    let mut reg = registry.write().await;
                    reg.upsert(agent, Instant::now())
                };
                if let Some(json) = ev {
                    info!("Discovery: {json}");
                    let _ = databus_tx.send(json);
                }
            }
        }
    }
}

/// BlueZ BLE Central scanner over system D-Bus (`org.bluez`), coexisting cleanly
/// with `ble_adv.rs` (`LEAdvertisingManager1`).
async fn run_ble_central_scanner(
    registry: SharedDiscovery,
    databus_tx: broadcast::Sender<String>,
    device_store: crate::SharedStore,
) {
    let conn = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            warn!("BLE Discovery: system D-Bus unavailable ({e}); skipping BLE scanner");
            return;
        }
    };

    // Set LE discovery filter + start discovery (ignore InProgress so we never disrupt other clients)
    let mut filter: HashMap<&str, Value<'_>> = HashMap::new();
    filter.insert("Transport", Value::from("le"));
    filter.insert("DuplicateData", Value::from(true));
    let _ = conn
        .call_method(
            Some("org.bluez"),
            "/org/bluez/hci0",
            Some("org.bluez.Adapter1"),
            "SetDiscoveryFilter",
            &(filter,),
        )
        .await;
    match conn
        .call_method(
            Some("org.bluez"),
            "/org/bluez/hci0",
            Some("org.bluez.Adapter1"),
            "StartDiscovery",
            &(),
        )
        .await
    {
        Ok(_) => info!("BLE Discovery: BlueZ LE Central scanner started on hci0"),
        Err(e) => debug!("BLE Discovery: StartDiscovery returned ({e}) — continuing to observe BlueZ objects"),
    }

    type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        let reply = match conn
            .call_method(
                Some("org.bluez"),
                "/",
                Some("org.freedesktop.DBus.ObjectManager"),
                "GetManagedObjects",
                &(),
            )
            .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Ok(objects) = reply.body().deserialize::<ManagedObjects>() else {
            continue;
        };

        for (path, ifaces) in objects {
            if !path.as_str().starts_with("/org/bluez/hci0/dev_") {
                continue;
            }
            let Some(dev_props) = ifaces.get("org.bluez.Device1") else {
                continue;
            };
            let ble_mac = dev_props
                .get("Address")
                .and_then(|v| String::try_from(v.clone()).ok())
                .unwrap_or_default();
            let bt_name = dev_props
                .get("Name")
                .or_else(|| dev_props.get("Alias"))
                .and_then(|v| String::try_from(v.clone()).ok())
                .unwrap_or_default();
            let rssi = dev_props
                .get("RSSI")
                .and_then(|v| i16::try_from(v.clone()).ok())
                .unwrap_or(0);

            let mut parsed_beacon: Option<OppoBleBeacon> = None;

            // Check ManufacturerData[0x079A] (OPPO)
            if let Some(mfg_val) = dev_props.get("ManufacturerData") {
                if let Ok(mfg_map) = HashMap::<u16, OwnedValue>::try_from(mfg_val.clone()) {
                    if let Some(raw_val) = mfg_map.get(&OPPO_MANUFACTURER_ID) {
                        if let Ok(bytes) = Vec::<u8>::try_from(raw_val.clone()) {
                            parsed_beacon = parse_oppo_ble_tlv(&bytes);
                        }
                    }
                }
            }

            // Check ServiceData[FD70] (OPPO CrossWakeup / SDP)
            if parsed_beacon.is_none() {
                if let Some(sd_val) = dev_props.get("ServiceData") {
                    if let Ok(sd_map) = HashMap::<String, OwnedValue>::try_from(sd_val.clone()) {
                        if let Some(raw_val) = sd_map.get(OPPO_FD70_UUID) {
                            if let Ok(bytes) = Vec::<u8>::try_from(raw_val.clone()) {
                                parsed_beacon = parse_oppo_ble_tlv(&bytes);
                            }
                        }
                    }
                }
            }

            let Some(beacon) = parsed_beacon else {
                continue;
            };

            let pdid = beacon
                .pdid
                .clone()
                .unwrap_or_else(|| ble_mac.replace(':', "").to_uppercase());
            if pdid.is_empty() || pdid == LOCAL_PDID {
                continue;
            }

            let (paired, stored_name, stored_model, stored_ip, stored_ad) = {
                let st = device_store.read().await;
                if let Some(d) = st.devices.get(&pdid) {
                    (
                        true,
                        d.device_name.clone(),
                        d.model_id.clone(),
                        if !d.last_lan_ip.is_empty() {
                            d.last_lan_ip.clone()
                        } else {
                            d.last_ip.clone()
                        },
                        d.account_digest.clone(),
                    )
                } else {
                    (
                        false,
                        String::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                    )
                }
            };

            let agent = DiscoveredAgent {
                device_id: pdid,
                device_name: if !stored_name.is_empty() {
                    stored_name
                } else {
                    bt_name
                },
                model_id: stored_model,
                ip: stored_ip,
                port: DEFAULT_SCP_PORT,
                ble_mac,
                account_digest: beacon.account_digest.unwrap_or(stored_ad),
                device_type: beacon.device_type.unwrap_or(1),
                source: "ble".to_string(),
                paired,
                rssi,
            };
            let ev = {
                let mut reg = registry.write().await;
                reg.upsert(agent, Instant::now())
            };
            if let Some(json) = ev {
                info!("Discovery: {json}");
                let _ = databus_tx.send(json);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oppo_ble_tlv_roundtrip() {
        let payload = crate::ble_adv::build_cross_wakeup_payload(
            [0x04, 0x81, 0x07, 0x48, 0xFD, 0xFF],
            "26C72C",
        );
        let parsed = parse_oppo_ble_tlv(&payload).expect("should parse OPPO BLE TLV");
        assert_eq!(parsed.pdid.as_deref(), Some("04810748FDFF"));
        assert_eq!(parsed.device_type, Some(11));
        assert_eq!(parsed.account_digest.as_deref(), Some("26C72C"));
    }

    #[test]
    fn avahi_line_filters_adb_and_accepts_oplus() {
        let adb_line = "=;wlan0;IPv4;adb-7f0513f3;_adb-tls-connect._tcp;local;Android.local;192.168.1.102;43383;\"name=PKG110\"";
        assert!(parse_avahi_line(adb_line).is_none());

        let oplus_line = "=;wlan0;IPv4;REDMI;_oplus-connect._tcp;local;Android.local;192.168.1.102;10152;\"PDID=04810748FDFF\" \"DN=Rei's REDMI Turbo 3\" \"AD=26C72C\"";
        let agent = parse_avahi_line(oplus_line).expect("should parse oplus-connect mDNS");
        assert_eq!(agent.device_id, "04810748FDFF");
        assert_eq!(agent.device_name, "Rei's REDMI Turbo 3");
        assert_eq!(agent.ip, "192.168.1.102");
        assert_eq!(agent.port, 10152);
        assert_eq!(agent.account_digest, "26C72C");
    }

    #[test]
    fn registry_merges_and_evicts_after_ttl() {
        let mut reg = DiscoveryRegistry::new();
        let t0 = Instant::now();
        let lan = DiscoveredAgent {
            device_id: "04810748FDFF".into(),
            device_name: "Rei's REDMI Turbo 3".into(),
            model_id: "2B1488".into(),
            ip: "192.168.1.102".into(),
            port: 10152,
            ble_mac: String::new(),
            account_digest: "26C72C".into(),
            device_type: 1,
            source: "lansdp".into(),
            paired: true,
            rssi: 0,
        };
        let found = reg.upsert(lan, t0).expect("first upsert emits agent_found");
        assert!(found.contains("\"event\":\"agent_found\""));

        // BLE update merges ble_mac + rssi without wiping ip
        let ble = DiscoveredAgent {
            device_id: "04810748FDFF".into(),
            device_name: String::new(),
            model_id: String::new(),
            ip: String::new(),
            port: 10152,
            ble_mac: "B0:9C:63:A7:1D:5B".into(),
            account_digest: String::new(),
            device_type: 1,
            source: "ble".into(),
            paired: false,
            rssi: -52,
        };
        let merged = reg.upsert(ble, t0 + Duration::from_secs(2)).expect("merge emits update");
        assert!(merged.contains("\"ip\":\"192.168.1.102\""));
        assert!(merged.contains("\"ble_mac\":\"B0:9C:63:A7:1D:5B\""));

        // Before TTL -> nothing evicted
        assert!(reg.evict_stale(t0 + Duration::from_secs(10)).is_empty());

        // After TTL -> evicted with agent_lost
        let lost = reg.evict_stale(t0 + Duration::from_secs(21));
        assert_eq!(lost.len(), 1);
        assert!(lost[0].contains("\"event\":\"agent_lost\""));
        assert!(lost[0].contains("\"device_id\":\"04810748FDFF\""));
    }

    #[tokio::test]
    async fn connect_coordinator_deduplicates_concurrent_dials() {
        let coord = ConnectCoordinator::new();
        let connected = AtomicBool::new(false);

        let lease1 = coord.try_acquire(&connected, "192.168.1.102", "04810748FDFF").await;
        assert!(lease1.is_some());

        // Second concurrent attempt to same IP or PDID must be deduplicated
        assert!(coord.try_acquire(&connected, "192.168.1.102", "").await.is_none());
        assert!(coord.try_acquire(&connected, "192.168.1.99", "04810748FDFF").await.is_none());

        // Drop lease -> can acquire again
        drop(lease1);
        assert!(coord.try_acquire(&connected, "192.168.1.102", "04810748FDFF").await.is_some());

        // When already connected -> rejected
        connected.store(true, Ordering::SeqCst);
        assert!(coord.try_acquire(&connected, "192.168.1.102", "04810748FDFF").await.is_none());
    }
}
