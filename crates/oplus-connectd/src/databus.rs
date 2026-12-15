use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

/// OAF Session-level AES-128-GCM cipher (`AppCipher` / `Lcg/b` in ColorOS 17 AccessoryFramework).
///
/// Wire frame layout on `sessionId = 8` (DataBus):
/// `[0x04][0x00, 0x01][t_be64 (8B)][AES-128-GCM ciphertext + 16B tag]`
///
/// Key derivation per message:
/// `mac = HMAC-SHA512(ksc, qc(8B) || qs(8B) || t_be64(8B))` (64 bytes)
/// - `key = mac[0..16]` (AES-128-GCM)
/// - `iv  = mac[16..28]` (12 bytes)
/// - `aad = mac[28..48]` (20 bytes)
#[derive(Debug, Clone)]
pub struct AppCipher {
    ksc: Vec<u8>,
    qcqs: [u8; 16],
    tx_counter: u64,
}

impl AppCipher {
    pub fn new(ksc: Vec<u8>, qc: [u8; 8], qs: [u8; 8]) -> Self {
        let mut qcqs = [0u8; 16];
        qcqs[0..8].copy_from_slice(&qc);
        qcqs[8..16].copy_from_slice(&qs);
        Self {
            ksc,
            qcqs,
            tx_counter: 0,
        }
    }

    fn derive_key_iv_aad(&self, t: u64) -> ([u8; 16], [u8; 12], [u8; 20]) {
        let mut input = [0u8; 24];
        input[0..16].copy_from_slice(&self.qcqs);
        input[16..24].copy_from_slice(&t.to_be_bytes());
        let mut mac = <HmacSha512 as Mac>::new_from_slice(&self.ksc).expect("HMAC accepts any key size");
        mac.update(&input);
        let digest = mac.finalize().into_bytes();
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut aad = [0u8; 20];
        key.copy_from_slice(&digest[0..16]);
        iv.copy_from_slice(&digest[16..28]);
        aad.copy_from_slice(&digest[28..48]);
        (key, iv, aad)
    }

    /// Decrypt an incoming `AppCipher` frame.
    /// - DataBus (`sid=8`): `[0x04][0x00, 0x01][t:u64 BE][ct+tag]` (11B header)
    /// - OShare / generic service (`sid=10+`): `[0x04][t:u64 BE][ct+tag]` (9B header)
    pub fn decrypt_frame(&self, frame: &[u8]) -> Result<(u64, Vec<u8>)> {
        if frame.len() < 9 + 16 {
            bail!("AppCipher frame too short: {}B", frame.len());
        }
        if frame[0] != 0x04 {
            bail!("Unexpected AppCipher marker: 0x{:02x}", frame[0]);
        }
        // Try 11-byte header first when [1..3] == [0x00, 0x01], otherwise 9-byte header.
        let offsets: &[usize] = if frame.len() >= 11 + 16 && frame[1] == 0x00 && frame[2] == 0x01 {
            &[3, 1]
        } else {
            &[1, 3]
        };
        let mut last_err = anyhow!("AppCipher AES-128-GCM decrypt failed");
        for &off in offsets {
            if frame.len() < off + 8 + 16 {
                continue;
            }
            let t = u64::from_be_bytes(frame[off..off + 8].try_into()?);
            let (key, iv, aad) = self.derive_key_iv_aad(t);
            let cipher = Aes128Gcm::new_from_slice(&key)
                .map_err(|e| anyhow!("AES-128-GCM init error: {e}"))?;
            if let Ok(plaintext) = cipher.decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &frame[off + 8..],
                    aad: &aad,
                },
            ) {
                return Ok((t, plaintext));
            }
            last_err = anyhow!("AppCipher AES-128-GCM decrypt failed (off={off}, t={t})");
        }
        Err(last_err)
    }

    /// Encrypt a plaintext payload using the 9-byte OAF service header (`[0x04][t:u64 BE][ct+tag]`).
    pub fn encrypt_frame_compact(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.tx_counter += 1;
        let t = self.tx_counter;
        let (key, iv, aad) = self.derive_key_iv_aad(t);
        let cipher = Aes128Gcm::new_from_slice(&key)
            .map_err(|e| anyhow!("AES-128-GCM init error: {e}"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("AppCipher AES-128-GCM encrypt failed"))?;
        let mut out = Vec::with_capacity(9 + ct.len());
        out.push(0x04);
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Encrypt a plaintext payload into an `AppCipher` frame with the next monotonic counter.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.tx_counter += 1;
        let t = self.tx_counter;
        let (key, iv, aad) = self.derive_key_iv_aad(t);
        let cipher = Aes128Gcm::new_from_slice(&key)
            .map_err(|e| anyhow!("AES-128-GCM init error: {e}"))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("AppCipher AES-128-GCM encrypt failed"))?;
        let mut out = Vec::with_capacity(11 + ct.len());
        out.push(0x04);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// DataBus Router (`DBR`) binary message envelope (`Lro/c;->r` / `DBR_SerializeUtil`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataBusMsg {
    pub original_addr: [u8; 6],
    pub seq: u64,
    pub local_src: [u8; 6],
    pub local_des: [u8; 6],
    pub msg_type: u8,
    pub version: u8,
    pub reserved: u16,
    pub flags: u8,
    pub protocol_filter: u32,
    pub link_type_filter: u32,
    pub cost_filter: u32,
    pub id_type: u8,
    pub des_list: Vec<[u8; 6]>,
    pub extra_data: Vec<u8>,
    pub payload: Vec<u8>,
}

impl DataBusMsg {
    pub const MSG_TYPE_HELLO: u8 = 3;
    pub const MSG_TYPE_DBS_BROADCAST: u8 = 42; // 0x2a
    pub const MSG_TYPE_DATASYNC: u8 = 81;      // 0x51 (D2D DataSyncMessage: battery, screen, cellular)
    pub const MSG_TYPE_DBS: u8 = 82;           // 0x52 (DataBusService: msg_topic_sync, msg_normal_topic_data)

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 52 {
            bail!("DataBusMsg too short: {}B", data.len());
        }
        let original_addr: [u8; 6] = data[0..6].try_into()?;
        let seq = u64::from_be_bytes(data[6..14].try_into()?);
        let local_src: [u8; 6] = data[14..20].try_into()?;
        let local_des: [u8; 6] = data[20..26].try_into()?;
        let msg_type = data[26];
        let version = data[27];
        let reserved = u16::from_be_bytes([data[28], data[29]]);
        let flags = data[30];
        let protocol_filter = u32::from_be_bytes(data[31..35].try_into()?);
        let link_type_filter = u32::from_be_bytes(data[35..39].try_into()?);
        let cost_filter = u32::from_be_bytes(data[39..43].try_into()?);
        let id_type = data[43];
        let des_size = u32::from_be_bytes(data[44..48].try_into()?) as usize;
        if des_size > 255 {
            bail!("DataBusMsg des_size too large: {des_size}");
        }
        let mut pos = 48usize;
        if pos + des_size * 6 + 4 > data.len() {
            bail!("DataBusMsg truncated des_list");
        }
        let mut des_list = Vec::with_capacity(des_size);
        for _ in 0..des_size {
            des_list.push(data[pos..pos + 6].try_into()?);
            pos += 6;
        }
        let extra_len = u32::from_be_bytes(data[pos..pos + 4].try_into()?) as usize;
        pos += 4;
        if pos + extra_len > data.len() {
            bail!("DataBusMsg truncated extra_data ({extra_len}B)");
        }
        let extra_data = data[pos..pos + extra_len].to_vec();
        pos += extra_len;
        let payload = data[pos..].to_vec();

        Ok(Self {
            original_addr,
            seq,
            local_src,
            local_des,
            msg_type,
            version,
            reserved,
            flags,
            protocol_filter,
            link_type_filter,
            cost_filter,
            id_type,
            des_list,
            extra_data,
            payload,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(52 + self.des_list.len() * 6 + self.extra_data.len() + self.payload.len());
        out.extend_from_slice(&self.original_addr);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.local_src);
        out.extend_from_slice(&self.local_des);
        out.push(self.msg_type);
        out.push(self.version);
        out.extend_from_slice(&self.reserved.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&self.protocol_filter.to_be_bytes());
        out.extend_from_slice(&self.link_type_filter.to_be_bytes());
        out.extend_from_slice(&self.cost_filter.to_be_bytes());
        out.push(self.id_type);
        out.extend_from_slice(&(self.des_list.len() as u32).to_be_bytes());
        for d in &self.des_list {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&(self.extra_data.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.extra_data);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Build a DataBus `HelloMsgPayload` (`msg_type = 3`) to reply to the phone's topology hello.
    pub fn build_hello(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        device_name: &str,
        seq: u64,
    ) -> Self {
        let local_hex = hex::encode(local_dev_id).to_uppercase();
        let json = serde_json::json!({
            "mPayLoadType": 1,
            "mPayLoad": {
                "mDeviceIdBondMap": { "1": local_hex },
                "mMprMode": 0,
                "mOnetId": local_hex,
                "mDeviceName": device_name,
                "mLinkType": 16,
                "mLinkCost": 2,
                "mProtocol": 1
            }
        });
        Self {
            original_addr: local_dev_id,
            seq,
            local_src: local_dev_id,
            local_des: peer_dev_id,
            msg_type: Self::MSG_TYPE_HELLO,
            version: 7,
            reserved: 0x0100,
            flags: 0,
            protocol_filter: 0xff,
            link_type_filter: 0xff,
            cost_filter: 0xff,
            id_type: 1,
            des_list: vec![peer_dev_id],
            extra_data: vec![],
            payload: json.to_string().into_bytes(),
        }
    }

    pub fn payload_text(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }

    /// Build a DataBus `msg_type = 82` (`0x52`, DBS) envelope carrying a `DbsMessage` JSON payload.
    pub fn build_dbs(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        seq: u64,
        json_payload: serde_json::Value,
    ) -> Self {
        Self {
            original_addr: local_dev_id,
            seq,
            local_src: local_dev_id,
            local_des: peer_dev_id,
            msg_type: Self::MSG_TYPE_DBS,
            version: 7,
            reserved: 0x0100,
            flags: 0,
            protocol_filter: 0xff,
            link_type_filter: 0xff,
            cost_filter: 0xff,
            id_type: 1,
            des_list: vec![peer_dev_id],
            extra_data: vec![],
            payload: json_payload.to_string().into_bytes(),
        }
    }

    /// Build a `msg_topic_sync` (`dbs_msg_type = "msg_topic_sync"`) matching ColorOS 17's live format.
    pub fn build_topic_sync(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        topics: &[&str],
        seq: u64,
    ) -> Self {
        let local_hex = hex::encode(local_dev_id).to_uppercase();
        let pub_entries: Vec<serde_json::Value> = topics
            .iter()
            .map(|t| serde_json::json!({ "dbs_topic_name": t, "dbs_topic_tag": 0 }))
            .collect();
        let sub_entries: Vec<serde_json::Value> = topics
            .iter()
            .map(|t| {
                serde_json::json!({
                    "dbs_topic_name": t,
                    "dbs_topic_tag": 0,
                    "dbs_topic_qos": { "single_device_single_sub": "false" }
                })
            })
            .collect();
        let msg = serde_json::json!({
            "dbs_msg_encrypt": true,
            "dbs_msg_from_device": local_hex,
            "dbs_msg_id": "",
            "dbs_msg_payload": {
                "sub": sub_entries,
                "pub": pub_entries,
            },
            "dbs_msg_priority": 100,
            "time": seq,
            "dbs_msg_to_device": "",
            "dbs_msg_type": "msg_topic_sync"
        });
        Self::build_dbs(local_dev_id, peer_dev_id, seq, msg)
    }

    /// Build a `msg_normal_topic_data` on any DataBus topic with a string value.
    pub fn build_topic_data(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        topic: &str,
        key: &str,
        value: &str,
        seq: u64,
    ) -> Self {
        Self::build_topic_data_json(
            local_dev_id,
            peer_dev_id,
            topic,
            key,
            serde_json::Value::String(value.to_string()),
            seq,
        )
    }

    /// Build a `msg_normal_topic_data` on any DataBus topic with an arbitrary JSON value.
    pub fn build_topic_data_json(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        topic: &str,
        key: &str,
        value: serde_json::Value,
        seq: u64,
    ) -> Self {
        let local_hex = hex::encode(local_dev_id).to_uppercase();
        let inner = serde_json::json!({
            "key": key,
            "value": value,
        })
        .to_string();
        let msg = serde_json::json!({
            "dbs_msg_type": "msg_normal_topic_data",
            "dbs_msg_topic": { "dbs_topic_name": topic, "dbs_topic_tag": 0 },
            "dbs_msg_from_device": local_hex,
            "dbs_msg_to_device": "",
            "dbs_msg_priority": 100,
            "dbs_msg_encrypt": true,
            "dbs_msg_id": format!("pc-{seq}"),
            "time": seq,
            "dbs_msg_payload": inner,
        });
        Self::build_dbs(local_dev_id, peer_dev_id, seq, msg)
    }

    /// Build a `msg_normal_topic_data` on `Oplus_MacConnect`.
    pub fn build_mac_topic_data(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        key: &str,
        value: &str,
        seq: u64,
    ) -> Self {
        Self::build_topic_data(local_dev_id, peer_dev_id, "Oplus_MacConnect", key, value, seq)
    }

    /// Build a `clipboard_state_first_time` message on `Oplus_MacConnect` matching
    /// `MacSceneManager.insertPcClipboardInfo` (inserts `crossdevice_clipboard_version`,
    /// `crossdevice_clipboard_source`, and `crossdevice_clipboard_state=1` into `LocalDataSource`).
    pub fn build_clipboard_state_first_time(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        seq: u64,
    ) -> Self {
        let state = serde_json::json!({
            "crossdeviceClipboardVersion": "1200",
            "source": "macos",
            "state": 1
        })
        .to_string();
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "clipboard_state_first_time", &state, seq)
    }

    /// Read the user's `phoneLock` preference (`"auto"` or `"every"`) from Electron's `config.json`.
    /// Matches official macOS `O+Connect.app` `background.js@434803`.
    pub fn read_cast_unlock_mode() -> &'static str {
        if let Ok(home) = std::env::var("HOME") {
            let path = format!("{home}/.config/oplus-connect-linux-electron/config.json");
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(map) = v.get("castScreenSettingMap").and_then(|x| x.as_object()) {
                        for (_dev, cfg) in map {
                            if let Some(mode) = cfg.get("phoneLock").and_then(|x| x.as_str()) {
                                if mode.eq_ignore_ascii_case("auto") {
                                    return "auto";
                                }
                            }
                        }
                    }
                }
            }
        }
        "every"
    }

    /// Build a `pcAbility` message on `Oplus_MacConnect` matching `MacSceneManager.dealwithPcAbility`.
    /// Required by ColorOS 17 to activate bidirectional clipboard sync, notifications, file flow,
    /// cross-device Screen Share (`ScreenShareAbility=1000`), and Game Cast (`GameCastAbility=1000`).
    pub fn build_pc_ability(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        seq: u64,
    ) -> Self {
        let unlock_mode = Self::read_cast_unlock_mode();
        let ability = serde_json::json!({
            "PCVersion": "17.100.15",
            "CastAbility": "1000",
            "GameCastAbility": "1000",
            "Synergy_CastUnlock_Version": "2000",
            "crossdeviceClipboardVersion": "1200",
            "Notice_ClipBoard": "1",
            "Notice_CrossDevice": "1",
            "Notice_MaterialFlow": "1",
            "Notice_AppRelay": "1",
            "Synergy_CastUnlock_Mode": unlock_mode,
            "ScreenShareAbility": "1000",
            "ScreenShareArrange": "0",
            "OSType": "macOS",
            "OSVersion": "15.0"
        })
        .to_string();
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "pcAbility", &ability, seq)
    }

    /// Build a `pcSsid` message on `Oplus_MacConnect` so ColorOS knows PC and phone share the same Wi-Fi.
    pub fn build_pc_ssid(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        ssid: &str,
        seq: u64,
    ) -> Self {
        let val = serde_json::json!({ "pcSsid": ssid }).to_string();
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "pcSsid", &val, seq)
    }

    /// Build a `cast_lockscreen_mode` update on `Oplus_MacConnect` (`"0"` = ask every time, `"1"` = auto-unlock).
    pub fn build_cast_lockscreen_mode(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        mode: &str,
        seq: u64,
    ) -> Self {
        let val = if mode.eq_ignore_ascii_case("auto") || mode == "1" { "1" } else { "0" };
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "cast_lockscreen_mode", val, seq)
    }

    /// Build a `clipboard_data` message on `Oplus_MacConnect` (ColorOS 17 `ClipboardBean` v1200).
    pub fn build_clipboard_text(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        text: &str,
        seq: u64,
    ) -> Self {
        let bean = serde_json::json!({
            "crossdeviceClipboardVersion": "1200",
            "source": "macos",
            "data": {
                "text": {
                    "content": text,
                    "encoding": "UTF-8"
                }
            }
        })
        .to_string();
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "clipboard_data", &bean, seq)
    }

    /// Build a `clipboard_data` image message on `Oplus_MacConnect` matching `neon-bridge/index.node`
    /// (`clipboard::clipboard_common::common_json::ImageData`: `{ base64, width, height, format, mime_type }`).
    pub fn build_clipboard_image(
        local_dev_id: [u8; 6],
        peer_dev_id: [u8; 6],
        png_bytes: &[u8],
        width: u32,
        height: u32,
        seq: u64,
    ) -> Self {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);
        let bean = serde_json::json!({
            "crossdeviceClipboardVersion": "1200",
            "source": "macos",
            "data": {
                "image": {
                    "type": "image/png",
                    "base64": b64,
                    "width": width,
                    "height": height
                }
            }
        })
        .to_string();
        Self::build_mac_topic_data(local_dev_id, peer_dev_id, "clipboard_data", &bean, seq)
    }
}

/// Incoming phone clipboard payload (plain text or PNG image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneClipboard {
    Text(String),
    Image(Vec<u8>),
}

/// Extract plain text or PNG image from an incoming `DbsMessage` JSON if it is a phone `clipboard_data` message.
pub fn extract_phone_clipboard(dbs_json: &str) -> Option<PhoneClipboard> {
    use base64::Engine;
    let root: serde_json::Value = serde_json::from_str(dbs_json).ok()?;
    if root.get("dbs_msg_type").and_then(|v| v.as_str()) != Some("msg_normal_topic_data") {
        return None;
    }
    let payload_val = root.get("dbs_msg_payload")?;
    let inner: serde_json::Value = match payload_val {
        serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
        obj => obj.clone(),
    };
    if inner.get("key").and_then(|v| v.as_str()) != Some("clipboard_data") {
        return None;
    }
    let val_field = inner.get("value")?;
    let bean: serde_json::Value = match val_field {
        serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
        obj => obj.clone(),
    };
    if bean.get("source").and_then(|v| v.as_str()) == Some("macos") {
        return None; // Ignore our own echo
    }
    let data = bean.get("data")?;
    if let Some(b64) = data.pointer("/image/base64").and_then(|v| v.as_str()) {
        let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&cleaned) {
            if !bytes.is_empty() {
                return Some(PhoneClipboard::Image(bytes));
            }
        }
    }
    data.get("text")?
        .get("content")?
        .as_str()
        .map(|s| PhoneClipboard::Text(s.to_string()))
}

/// Parsed phone notification received over DataBus (`Oplus_HeySynergy_PcConnect_SyncNotification_Publisher` or `Oplus_MacConnect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneNotification {
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub key: String,
}

/// Extract a live phone notification (or SMS verification code / incoming call) from a `DbsMessage` JSON.
pub fn extract_phone_notification(dbs_json: &str) -> Option<PhoneNotification> {
    let root: serde_json::Value = serde_json::from_str(dbs_json).ok()?;
    if root.get("dbs_msg_type").and_then(|v| v.as_str()) != Some("msg_normal_topic_data") {
        return None;
    }
    let payload_val = root.get("dbs_msg_payload")?;
    let inner: serde_json::Value = match payload_val {
        serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
        obj => obj.clone(),
    };
    let msg_key = inner.get("key").and_then(|v| v.as_str()).unwrap_or("");
    let val_field = inner.get("value")?;
    let val_obj: serde_json::Value = match val_field {
        serde_json::Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| serde_json::Value::String(s.clone())),
        obj => obj.clone(),
    };

    match msg_key {
        "HeySynergy_Notification_Add" => {
            let app_name = val_obj
                .pointer("/headerView/label")
                .or_else(|| val_obj.get("appName"))
                .or_else(|| val_obj.get("pkgName"))
                .and_then(|v| v.as_str())
                .unwrap_or("Phone")
                .to_string();
            let title = val_obj
                .pointer("/contentView/title")
                .or_else(|| val_obj.get("title"))
                .or_else(|| val_obj.get("notificationTitle"))
                .and_then(|v| v.as_str())
                .unwrap_or(&app_name)
                .to_string();
            let body = val_obj
                .pointer("/contentView/text")
                .or_else(|| val_obj.pointer("/contentView/content"))
                .or_else(|| val_obj.get("text"))
                .or_else(|| val_obj.get("content"))
                .or_else(|| val_obj.get("notificationContent"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let key = val_obj
                .get("key")
                .or_else(|| val_obj.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if title.is_empty() && body.is_empty() {
                return None;
            }
            Some(PhoneNotification {
                app_name,
                title,
                body,
                key,
            })
        }
        "VerificationCode" => {
            let code = val_obj
                .get("verificationCode")
                .or_else(|| val_obj.get("code"))
                .and_then(|v| v.as_str())
                .or_else(|| val_obj.as_str())
                .unwrap_or("");
            if code.is_empty() {
                return None;
            }
            Some(PhoneNotification {
                app_name: "Phone Verification Code".to_string(),
                title: format!("Code: {code}"),
                body: "Received verification code from phone".to_string(),
                key: format!("otp-{code}"),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_cipher_encrypt_decrypt_roundtrip_and_live_key_derivation() {
        let ksc = hex::decode("053e6c63bdba5cbad401d54296eb75e7").unwrap();
        let qc: [u8; 8] = hex::decode("0031de8107f05365").unwrap().try_into().unwrap();
        let qs: [u8; 8] = hex::decode("9729e3836be41dae").unwrap().try_into().unwrap();

        let mut cipher = AppCipher::new(ksc, qc, qs);
        let msg = DataBusMsg::build_hello(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x04, 0x81, 0x07, 0x48, 0xfd, 0xff],
            "Miyabi",
            1,
        );
        let encoded = msg.encode();
        let frame = cipher.encrypt_frame(&encoded).unwrap();
        assert_eq!(frame[0], 0x04);
        assert_eq!(&frame[1..3], &[0x00, 0x01]);
        assert_eq!(u64::from_be_bytes(frame[3..11].try_into().unwrap()), 1);

        let (t, dec) = cipher.decrypt_frame(&frame).unwrap();
        assert_eq!(t, 1);
        let parsed = DataBusMsg::parse(&dec).unwrap();
        assert_eq!(parsed, msg);
        assert!(parsed.payload_text().contains("mDeviceIdBondMap"));
    }

    #[test]
    fn databus_msg_parses_live_coloros17_hello_prefix() {
        // Decrypted prefix from live PKG110 ColorOS 17 Session 8 capture
        let mut raw = hex::decode(
            "04810748fdff000001a271c8315e04810748fdff0011223344550307010000000000ff000000ff000000ff010000000100112233445500000000",
        )
        .unwrap();
        raw.extend_from_slice(br#"{"mPayLoad":{"mDeviceIdBondMap":{"1":"04810748FDFF"}}}"#);
        let msg = DataBusMsg::parse(&raw).unwrap();
        assert_eq!(hex::encode(msg.original_addr), "04810748fdff");
        assert_eq!(hex::encode(msg.local_des), "001122334455");
        assert_eq!(msg.msg_type, DataBusMsg::MSG_TYPE_HELLO);
        assert_eq!(msg.version, 7);
        assert_eq!(msg.des_list.len(), 1);
        assert!(msg.payload_text().contains("04810748FDFF"));
    }

    #[test]
    fn clipboard_message_roundtrip_and_extract() {
        let pc = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let phone = [0x04, 0x81, 0x07, 0x48, 0xfd, 0xff];
        let msg = DataBusMsg::build_clipboard_text(pc, phone, "hello linux", 42);
        // Should ignore source=="macos" echo
        assert_eq!(extract_phone_clipboard(&msg.payload_text()), None);

        // Simulate phone-originated clipboard_data
        let phone_json = msg.payload_text().replace("macos", "phone");
        assert_eq!(
            extract_phone_clipboard(&phone_json),
            Some(PhoneClipboard::Text("hello linux".to_string()))
        );

        // Image clipboard roundtrip
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01";
        let img_msg = DataBusMsg::build_clipboard_image(pc, phone, png, 1, 1, 43);
        let phone_img_json = img_msg.payload_text().replace("macos", "phone");
        assert_eq!(
            extract_phone_clipboard(&phone_img_json),
            Some(PhoneClipboard::Image(png.to_vec()))
        );
    }
}
