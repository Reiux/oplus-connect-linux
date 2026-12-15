use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use tracing::{info, warn};

/// Connection & mTLS info pushed by the phone in `init.connected` on `app:oshare.mac.agent`.
#[derive(Debug, Clone)]
pub struct OShareInitInfo {
    pub ip: String,
    pub port: u16,
    pub ca_cert: String,
    pub client_cert: String,
    pub client_pri_key: String,
    pub default_path: String,
    pub file_mgr_version: i64,
    pub app_name: String,
    pub app_version: String,
    pub permissions: i64,
}

/// Tracks dynamically created OAF service sessions (`CreateServiceRequest` on `sessionId = 1`)
/// and handles `app:oshare.mac.agent` JSON RPC + legacy OAF FileTransfer.
#[derive(Default)]
pub struct OShareRouter {
    /// Maps OAF `session_id` -> `(profile_id, channel_id)`
    sessions: HashMap<u16, (String, u16)>,
    /// Active incoming legacy file transfer (if any)
    active_rx: Option<IncomingFile>,
    /// Latest `init.connected` mTLS & server info from the phone
    pub init_info: Option<OShareInitInfo>,
    /// Primary OShare control session ID (channel 104)
    pub ctrl_sid: Option<u16>,
    /// Phone device ID (e.g. "04810748FDFF")
    pub peer_device_id: String,
    /// Active OShare WebSocket endpoint `(ip, port)` to avoid duplicate connections
    active_ws_endpoint: Option<(String, u16)>,
    /// Sender into active client WebSocket (for `get <phone_path>` downloadRequest)
    pub ws_client_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    /// Queued `downloadRequest` frames waiting for phone `serverstart`
    pub pending_downloads: Vec<String>,
    /// Local mTLS upload server (PC -> Phone)
    pub upload_server: Option<crate::oshare_transfer::OShareUploadServer>,
}

struct IncomingFile {
    trans_id: i64,
    file_name: String,
    expected_size: u64,
    received_bytes: u64,
    dest_path: PathBuf,
    file: File,
}

impl OShareRouter {
    pub fn register_service(&mut self, profile_id: &str, session_ids: &[u16], channel_ids: &[u16]) {
        for (idx, &sid) in session_ids.iter().enumerate() {
            let cid = channel_ids.get(idx).copied().unwrap_or(0);
            info!("  OShareRouter: bound session_id={sid} -> profile={profile_id} channel={cid}");
            self.sessions.insert(sid, (profile_id.to_string(), cid));
            if profile_id == "app:oshare.mac.agent" && cid == 104 {
                self.ctrl_sid = Some(sid);
            }
        }
    }

    pub fn lookup(&self, sid: u16) -> Option<(&str, u16)> {
        self.sessions.get(&sid).map(|(p, c)| (p.as_str(), *c))
    }

    pub fn build_capability_sync(&self) -> Vec<u8> {
        let dev = self.device_id_or_default();
        serde_json::json!({
            "api": "init.capability.sync",
            "body": {
                "fileMgrVersion": 2000,
                "deviceId": dev,
            }
        })
        .to_string()
        .into_bytes()
    }

    pub fn build_file_root_req(&self, session_id: &str) -> Vec<u8> {
        let dev = self.device_id_or_default();
        serde_json::json!({
            "api": "file.root",
            "deviceId": dev,
            "header": {
                "clientVersion": "1.0.0",
                "apilevel": "1"
            },
            "body": {
                "deviceId": dev
            },
            "sessionId": session_id
        })
        .to_string()
        .into_bytes()
    }

    pub fn build_file_path_list_req(
        &self,
        path: &str,
        page_no: u32,
        page_size: u32,
        session_id: &str,
    ) -> Vec<u8> {
        let dev = self.device_id_or_default();
        serde_json::json!({
            "api": "file.path.list",
            "deviceId": dev,
            "header": {
                "clientVersion": "1.0.0",
                "apilevel": "1"
            },
            "body": {
                "pageNo": page_no,
                "pageSize": page_size,
                "pageName": "sn",
                "sortOrder": 0,
                "filePath": path,
                "needThumbnail": false,
                "deviceId": dev
            },
            "sessionId": session_id
        })
        .to_string()
        .into_bytes()
    }

    pub fn build_file_recent_req(&self, session_id: &str) -> Vec<u8> {
        let dev = self.device_id_or_default();
        serde_json::json!({
            "api": "file.recently.list",
            "deviceId": dev,
            "header": {
                "clientVersion": "1.0.0",
                "apilevel": "1"
            },
            "body": {
                "type": 1,
                "deviceId": dev
            },
            "sessionId": session_id
        })
        .to_string()
        .into_bytes()
    }

    pub fn build_ws_clientstart_req(&self, session_id: &str) -> Vec<u8> {
        serde_json::json!({
            "api": "websocket.request",
            "sessionId": session_id,
            "header": {
                "clientVersion": "1.0.0",
                "apilevel": "1"
            },
            "body": {
                "method": "clientstart"
            }
        })
        .to_string()
        .into_bytes()
    }

    pub fn build_ws_serverstart_req(&self, local_ip: &str, port: u16, session_id: &str) -> Vec<u8> {
        serde_json::json!({
            "api": "websocket.request",
            "sessionId": session_id,
            "header": {
                "clientVersion": "1.0.0",
                "apilevel": "1"
            },
            "body": {
                "method": "serverstart",
                "ip": local_ip,
                "port": port
            }
        })
        .to_string()
        .into_bytes()
    }

    /// Build an OShare `downloadRequest` WebSocket frame matching `libOshareLib.dylib`'s
    /// `DownloadFileInfo` (`taskId`, `senderId`, `senderName`, `files: [{ filePath, fileId, fileUri }]`).
    pub fn build_download_request_ws_msg(phone_paths: &[String], sender_name: &str) -> String {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let files: Vec<serde_json::Value> = phone_paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                serde_json::json!({
                    "filePath": p,
                    "fileId": format!("{}", now_ns.wrapping_add(i as u64 + 1)),
                    "fileUri": ""
                })
            })
            .collect();
        let payload = serde_json::json!({
            "taskId": format!("{now_ns}"),
            "senderId": "001122334455",
            "senderName": sender_name,
            "files": files
        });
        format!("action:1:downloadRequest?{payload}")
    }

    fn device_id_or_default(&self) -> &str {
        if self.peer_device_id.is_empty() {
            "04810748FDFF"
        } else {
            &self.peer_device_id
        }
    }

    /// Handle an incoming (decrypted & decompressed) payload on a registered dynamic OAF session.
    /// Returns zero or more JSON reply payloads to send back on the same `session_id`.
    pub fn handle_data(&mut self, sid: u16, data: &[u8]) -> Vec<Vec<u8>> {
        let (profile, channel) = match self.sessions.get(&sid) {
            Some((p, c)) => (p.clone(), *c),
            None => return Vec::new(),
        };

        if let Ok(text) = std::str::from_utf8(data) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(text.trim()) {
                // 1) ColorOS 17 `app:oshare.mac.agent` JSON RPC (`api` field)
                if let Some(api) = val.get("api").and_then(|v| v.as_str()) {
                    return self.handle_oshare_api(sid, api, &val);
                }

                // 2) Legacy OAF FileTransfer (`msgId` field)
                let msg_id = val.get("msgId").and_then(|v| v.as_str()).unwrap_or("");
                info!(
                    "  -> OShare/Service CTRL (sid={sid}, ch={channel}, profile={profile}): msgId={msg_id:?}"
                );
                if msg_id == "filetransfer-setup-req" {
                    let trans_id = val.get("transId").and_then(|v| v.as_i64()).unwrap_or(1);
                    let raw_name = val
                        .get("fileName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("received_file.bin");
                    let safe_name = PathBuf::from(raw_name)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("received_file.bin")
                        .to_string();
                    let expected_size = val.get("fileSize").and_then(|v| v.as_u64()).unwrap_or(0);

                    let download_dir = download_dir();
                    let _ = fs::create_dir_all(&download_dir);
                    let dest_path = download_dir.join(&safe_name);
                    match File::create(&dest_path) {
                        Ok(file) => {
                            info!(
                                "  OShare RX starting: {:?} ({expected_size}B) -> {:?}",
                                safe_name, dest_path
                            );
                            self.active_rx = Some(IncomingFile {
                                trans_id,
                                file_name: safe_name.clone(),
                                expected_size,
                                received_bytes: 0,
                                dest_path,
                                file,
                            });
                            let rsp = serde_json::json!({
                                "msgId": "filetransfer-setup-rsp",
                                "transId": trans_id,
                                "result": "ok",
                                "reason": 0,
                                "maxWindowSize": 65536,
                                "flowControlFlag": 0,
                                "fileName": safe_name,
                            });
                            return vec![rsp.to_string().into_bytes()];
                        }
                        Err(e) => {
                            warn!("  Failed to create {:?}: {e}", dest_path);
                        }
                    }
                }
                return Vec::new();
            }
        }

        // Otherwise treat as binary file data chunk if a legacy transfer is active
        if let Some(ref mut rx) = self.active_rx {
            if let Err(e) = rx.file.write_all(data) {
                warn!("  OShare write error on {:?}: {e}", rx.dest_path);
                return Vec::new();
            }
            rx.received_bytes += data.len() as u64;
            if rx.expected_size > 0 && rx.received_bytes >= rx.expected_size {
                let _ = rx.file.flush();
                info!(
                    "  *** OShare FILE RECEIVED! *** {:?} ({}B) saved to {:?}",
                    rx.file_name, rx.received_bytes, rx.dest_path
                );
                let completed_name = rx.file_name.clone();
                let trans_id = rx.trans_id;
                self.active_rx = None;
                let rsp = serde_json::json!({
                    "msgId": "filetransfer-complete-rsp",
                    "transId": trans_id,
                    "result": "ok",
                    "reason": 0,
                    "fileName": completed_name,
                });
                return vec![rsp.to_string().into_bytes()];
            }
        } else {
            info!(
                "  -> OShare/Service DATA (sid={sid}, ch={channel}, profile={profile}, {}B): hex={}",
                data.len(),
                hex::encode(&data[..data.len().min(64)])
            );
        }
        Vec::new()
    }

    fn handle_oshare_api(&mut self, sid: u16, api: &str, val: &serde_json::Value) -> Vec<Vec<u8>> {
        let status = val.get("statusCode").and_then(|v| v.as_i64()).unwrap_or(-1);
        match api {
            "init.connected" => {
                if let Some(res) = val.get("result") {
                    let info_obj = OShareInitInfo {
                        ip: res.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        port: res.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                        ca_cert: res.get("caCert").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        client_cert: res.get("clientCert").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        client_pri_key: res.get("clientPriKey").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        default_path: res
                            .get("defaultPath")
                            .and_then(|v| v.as_str())
                            .unwrap_or("/storage/emulated/0/Download/OPPO Connect")
                            .to_string(),
                        file_mgr_version: res.get("fileMgrVersion").and_then(|v| v.as_i64()).unwrap_or(0),
                        app_name: res.get("appName").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        app_version: res.get("appVersion").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        permissions: res.get("permissions").and_then(|v| v.as_i64()).unwrap_or(0),
                    };
                    info!(
                        "  *** OSHARE READY! *** {} v{} @ https://{}:{} (fileMgrVersion={}, perms={}, defaultPath={:?})",
                        info_obj.app_name,
                        info_obj.app_version,
                        info_obj.ip,
                        info_obj.port,
                        info_obj.file_mgr_version,
                        info_obj.permissions,
                        info_obj.default_path,
                    );
                    save_oshare_certs(&info_obj);
                    self.init_info = Some(info_obj);
                    self.ctrl_sid = Some(sid);
                    info!("  Interactive CLI ready! Type: root | ls [path] | recent | get <phone_path> | put <local_path> | help");
                    return vec![
                        self.build_capability_sync(),
                        self.build_file_root_req("oplus-linux-root-1"),
                    ];
                }
            }
            "file.root" => {
                info!("  === PHONE STORAGE ROOTS (status={status}) ===");
                if let Some(arr) = val
                    .pointer("/result/data")
                    .and_then(|v| v.as_array())
                {
                    for item in arr {
                        let name = item.get("name").or_else(|| item.get("fileName")).and_then(|v| v.as_str()).unwrap_or("?");
                        let path = item.get("path").or_else(|| item.get("filePath")).and_then(|v| v.as_str()).unwrap_or("");
                        let cat = item.get("category").or_else(|| item.get("type")).map(|v| v.to_string()).unwrap_or_default();
                        info!("    - {name}  path={path:?}  type={cat}");
                    }
                } else {
                    info!("    raw: {}", val);
                }
            }
            "file.path.list" | "file.recently.list" | "file.category.query" => {
                let items = val
                    .pointer("/result/data/result")
                    .and_then(|v| v.as_array())
                    .or_else(|| val.pointer("/result/data").and_then(|v| v.as_array()));
                if let Some(arr) = items {
                    info!("  === PHONE FILES ({api}, {} items, status={status}) ===", arr.len());
                    for item in arr.iter().take(40) {
                        let is_dir = item.get("isDir").or_else(|| item.get("folder")).and_then(|v| v.as_bool()).unwrap_or(false)
                            || item.get("fileType").and_then(|v| v.as_str()) == Some("files")
                            || item.get("folderItem").is_some();
                        let name = item.get("fileName").or_else(|| item.get("name")).and_then(|v| v.as_str()).unwrap_or("?");
                        let size = item.get("fileSize").or_else(|| item.get("size")).and_then(|v| v.as_u64()).unwrap_or(0);
                        let path = item.get("filePath").or_else(|| item.get("path")).and_then(|v| v.as_str()).unwrap_or("");
                        let id = item.get("fileId").map(|v| v.to_string()).unwrap_or_default();
                        let tag = if is_dir { "[DIR] " } else { "[FILE]" };
                        info!("    {tag} {name} ({size}B, id={id})  {path}");
                    }
                    if arr.len() > 40 {
                        info!("    ... and {} more", arr.len() - 40);
                    }
                } else {
                    let preview: String = val.to_string().chars().take(500).collect();
                    info!("  -> OShare {api} (status={status}): {preview}");
                }
            }
            "websocket.request" => {
                if let Some(body) = val.get("body") {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let port = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    info!(
                        "  *** OSHARE WEBSOCKET REQUEST *** method={method:?} endpoint={ip}:{port}"
                    );
                    if method == "serverstart" && !ip.is_empty() && port > 0 {
                        if self.active_ws_endpoint.as_ref() == Some(&(ip.clone(), port)) {
                            info!("  OShare WS already connected to {ip}:{port}, reusing existing session");
                            if let Some(ref tx) = self.ws_client_tx {
                                for pending in self.pending_downloads.drain(..) {
                                    let _ = tx.send(pending);
                                }
                            }
                        } else if let Some(ref init_info) = self.init_info {
                            self.active_ws_endpoint = Some((ip.clone(), port));
                            let pending = std::mem::take(&mut self.pending_downloads);
                            let tx = crate::oshare_transfer::spawn_ws_client(
                                ip,
                                port,
                                init_info.clone(),
                                pending,
                            );
                            self.ws_client_tx = Some(tx);
                        } else {
                            warn!("  Cannot start OShare WS client: init.connected not received yet");
                        }
                    }
                }
            }
            other => {
                let preview: String = val.to_string().chars().take(500).collect();
                info!("  -> OShare API {other:?} (status={status}): {preview}");
            }
        }
        Vec::new()
    }
}

fn save_oshare_certs(info_obj: &OShareInitInfo) {
    if let Ok(home) = std::env::var("HOME") {
        let dir = PathBuf::from(home)
            .join(".config")
            .join("oplus-connect-linux")
            .join("oshare_certs");
        if fs::create_dir_all(&dir).is_ok() {
            let _ = fs::write(dir.join("ca.pem"), &info_obj.ca_cert);
            let _ = fs::write(dir.join("client.pem"), &info_obj.client_cert);
            let _ = fs::write(dir.join("client.key"), &info_obj.client_pri_key);
            let _ = fs::write(
                dir.join("endpoint.txt"),
                format!("{}:{}", info_obj.ip, info_obj.port),
            );
            info!("  Saved OShare mTLS certs to {:?}", dir);
        }
    }
}

fn download_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join("Downloads").join("O+Connect")
    } else {
        PathBuf::from("/tmp/oplus-connect-downloads")
    }
}
