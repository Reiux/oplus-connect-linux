use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub device_name: String,
    pub model_id: String,
    pub ksc_hex: String,
    pub ksc_alias_hex: String,
    pub last_ip: String,
    #[serde(default)]
    pub last_lan_ip: String,
    #[serde(default)]
    pub account_digest: String,
}

fn is_lan_ip(ip: &str) -> bool {
    !ip.is_empty() && !ip.starts_with("172.31.") && ip != "127.0.0.1"
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PairedDeviceStore {
    pub devices: HashMap<String, PairedDevice>,
}

impl PairedDeviceStore {
    pub fn default_path() -> PathBuf {
        if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home)
                .join(".config")
                .join("oplus-connect-linux")
                .join("paired_devices.json")
        } else {
            PathBuf::from("paired_devices.json")
        }
    }

    pub fn load() -> Self {
        let path = Self::default_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::default_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, json)?;
        Ok(())
    }

    pub fn upsert(&mut self, mut dev: PairedDevice) -> Result<()> {
        if let Some(existing) = self.devices.get(&dev.device_id) {
            if dev.account_digest.is_empty() {
                dev.account_digest = existing.account_digest.clone();
            }
            if dev.last_lan_ip.is_empty() {
                dev.last_lan_ip = existing.last_lan_ip.clone();
            }
        }
        if is_lan_ip(&dev.last_ip) {
            dev.last_lan_ip = dev.last_ip.clone();
        }
        self.devices.insert(dev.device_id.clone(), dev);
        self.save()
    }

    pub fn update_lan_hint(&mut self, device_id: &str, ip: &str, account_digest: &str) -> Result<()> {
        let upper = device_id.to_uppercase();
        if let Some(dev) = self.devices.get_mut(&upper) {
            let mut changed = false;
            if !ip.is_empty() && dev.last_ip != ip {
                dev.last_ip = ip.to_string();
                changed = true;
            }
            if is_lan_ip(ip) && dev.last_lan_ip != ip {
                dev.last_lan_ip = ip.to_string();
                changed = true;
            }
            if !account_digest.is_empty() && dev.account_digest != account_digest {
                dev.account_digest = account_digest.to_string();
                changed = true;
            }
            if changed {
                self.save()?;
            }
        }
        Ok(())
    }

    pub fn find_ksc_by_device_id(&self, device_id_hex: &str) -> Option<Vec<u8>> {
        let upper = device_id_hex.to_uppercase();
        self.devices
            .get(&upper)
            .or_else(|| self.devices.get(device_id_hex))
            .and_then(|d| hex::decode(&d.ksc_hex).ok())
    }
}
