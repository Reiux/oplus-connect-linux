use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{info, warn};

use crate::oshare::OShareInitInfo;

const IO_BUF_SIZE: usize = 256 * 1024;
const MAX_CONCURRENT_DOWNLOADS: usize = 3;

#[derive(Debug)]
struct OShareCertVerifier;

impl ServerCertVerifier for OShareCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` configured for OShare mTLS (`client.pem` + `client.key`).
/// ColorOS 17's local OShare CA cert lacks X.509 v3 `BasicConstraints: CA:TRUE` / SAN extensions,
/// so we use a custom verifier while still presenting our mTLS client cert/key, matching macOS
/// `OshareLib`'s `CertificateVerification.none` over the UKEY2/KSC-authenticated LAN link.
pub fn build_mtls_config(info_obj: &OShareInitInfo) -> Result<Arc<ClientConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut cert_reader = BufReader::new(info_obj.client_cert.as_bytes());
    let client_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<std::result::Result<Vec<_>, _>>()?;

    let mut key_reader = BufReader::new(info_obj.client_pri_key.as_bytes());
    let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow!("No private key found in clientPriKey PEM"))?;

    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OShareCertVerifier))
        .with_client_auth_cert(client_certs, client_key)?;

    Ok(Arc::new(config))
}

/// Build a `rustls::ServerConfig` for our local PC -> Phone OShare mTLS server,
/// reusing the phone-signed `client.pem` + `client.key` (`CN=localhost`, issued by `OShareCa`).
pub fn build_mtls_server_config(info_obj: &OShareInitInfo) -> Result<Arc<ServerConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut cert_reader = BufReader::new(info_obj.client_cert.as_bytes());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<std::result::Result<Vec<_>, _>>()?;

    let mut key_reader = BufReader::new(info_obj.client_pri_key.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow!("No private key found in clientPriKey PEM"))?;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Single file entry within an outbound PC -> Phone `UploadTask`.
#[derive(Debug, Clone)]
pub struct UploadFileItem {
    pub file_id: String,
    pub file_name: String,
    pub local_path: PathBuf,
    pub size: u64,
    pub mime_type: String,
}

/// Outbound PC -> Phone file task (single or batch) stored by `OShareUploadServer`.
#[derive(Debug, Clone)]
pub struct UploadTask {
    pub task_id: String,
    pub sender_name: String,
    pub files: Vec<UploadFileItem>,
}

impl UploadTask {
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn summary_name(&self) -> String {
        if self.files.len() == 1 {
            self.files[0].file_name.clone()
        } else {
            format!("{} (+{} more)", self.files[0].file_name, self.files.len().saturating_sub(1))
        }
    }

    pub fn manifest_json(&self) -> String {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let first = &self.files[0];
        let dest_dir = "/storage/emulated/0/Download/OPPO Connect";
        let top_target = if self.files.len() == 1 {
            format!("{dest_dir}/{}", first.file_name)
        } else {
            dest_dir.to_string()
        };
        let file_entries: Vec<serde_json::Value> = self
            .files
            .iter()
            .map(|f| {
                serde_json::json!({
                    "name": f.file_name,
                    "size": f.size,
                    "mimeType": f.mime_type,
                    "fileId": f.file_id,
                    "filePath": f.local_path.to_string_lossy(),
                    "targetPath": format!("{dest_dir}/{}", f.file_name),
                    "createTime": now_ms,
                    "isFolder": false
                })
            })
            .collect();
        serde_json::json!({
            "taskId": self.task_id,
            "senderId": "001122334455",
            "senderName": self.sender_name,
            "fileName": first.file_name,
            "mimeType": first.mime_type,
            "fileCount": self.files.len(),
            "totalSize": self.total_size(),
            "targetPath": top_target,
            "thumbnail_height": 0,
            "thumbnail_width": 0,
            "file": file_entries
        })
        .to_string()
    }
}

/// Handle to our local PC -> Phone OShare mTLS WebSocket + HTTPS server.
#[derive(Clone)]
pub struct OShareUploadServer {
    pub port: u16,
    tasks: Arc<Mutex<HashMap<String, UploadTask>>>,
    pending_ws_tx: mpsc::UnboundedSender<UploadTask>,
}

impl OShareUploadServer {
    pub async fn start(info_obj: &OShareInitInfo) -> Result<Self> {
        let server_cfg = build_mtls_server_config(info_obj)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let port = listener.local_addr()?.port();
        let tasks: Arc<Mutex<HashMap<String, UploadTask>>> = Arc::new(Mutex::new(HashMap::new()));
        let (pending_ws_tx, pending_ws_rx) = mpsc::unbounded_channel::<UploadTask>();
        let shared_pending = Arc::new(Mutex::new(pending_ws_rx));

        info!("OShare Upload mTLS server listening on 0.0.0.0:{port}");

        let tasks_bg = tasks.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp, peer)) => {
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let tasks_c = tasks_bg.clone();
                        let pending_c = shared_pending.clone();
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_upload_server_conn(acc, tcp, peer, tasks_c, pending_c).await
                            {
                                warn!("OShare Upload server conn from {peer} ended: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("OShare Upload server accept error: {e}");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            port,
            tasks,
            pending_ws_tx,
        })
    }

    pub async fn queue_files(&self, local_paths: Vec<PathBuf>, sender_name: &str) -> Result<UploadTask> {
        if local_paths.is_empty() {
            bail!("No files provided");
        }
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let mut files = Vec::with_capacity(local_paths.len());
        for (idx, local_path) in local_paths.into_iter().enumerate() {
            let meta = fs::metadata(&local_path)?;
            if !meta.is_file() {
                bail!("Not a regular file: {:?}", local_path);
            }
            let file_name = local_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("Invalid filename"))?
                .to_string();
            files.push(UploadFileItem {
                file_id: format!("{}", now_ns.wrapping_add(idx as u64 + 1)),
                mime_type: guess_mime(&file_name).to_string(),
                file_name,
                local_path,
                size: meta.len(),
            });
        }
        let task = UploadTask {
            task_id: format!("{}", now_ns),
            sender_name: sender_name.to_string(),
            files,
        };
        self.tasks
            .lock()
            .await
            .insert(task.task_id.clone(), task.clone());
        let _ = self.pending_ws_tx.send(task.clone());
        Ok(task)
    }
}

async fn handle_upload_server_conn(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: std::net::SocketAddr,
    tasks: Arc<Mutex<HashMap<String, UploadTask>>>,
    pending_rx: Arc<Mutex<mpsc::UnboundedReceiver<UploadTask>>>,
) -> Result<()> {
    let mut tls = acceptor.accept(tcp).await?;

    // Read HTTP/1.1 request headers
    let mut hdr_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = tls.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_crlf_crlf(&hdr_buf) {
            break pos;
        }
        if hdr_buf.len() > 65536 {
            bail!("HTTP request headers too large");
        }
    };

    let req_str = String::from_utf8_lossy(&hdr_buf[..header_end]).into_owned();
    let first_line = req_str.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    info!("OShare Upload Server RX from {peer}: {first_line}");

    let is_ws = req_str
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("upgrade:") && l.to_ascii_lowercase().contains("websocket"));

    if is_ws {
        let ws_key = req_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| anyhow!("Missing Sec-WebSocket-Key"))?;
        let accept = derive_accept_key(ws_key.as_bytes());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tls.write_all(resp.as_bytes()).await?;
        tls.flush().await?;

        let mut ws = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
        info!("*** PHONE CONNECTED TO OUR OSHARE UPLOAD WEBSOCKET! *** ({peer})");

        // Send versionNegotiation first, matching phone's server behavior
        let ver_msg = r#"action:0:versionNegotiation?{"version":2,"protocolVersion":4}"#;
        info!("  <- Upload WS TX: {ver_msg}");
        ws.send(Message::Text(ver_msg.to_string())).await?;

        let mut negotiated = false;
        let mut rx_guard = pending_rx.lock().await;

        loop {
            tokio::select! {
                Some(task) = rx_guard.recv(), if negotiated => {
                    let msg = format!(
                        r#"action:1:sendRequest?{{"taskId":"{}","isMessageSend":"true","messageId":"msg_{}"}}"#,
                        task.task_id, task.task_id
                    );
                    info!("  <- Upload WS TX sendRequest (bigmessage): {}", task.summary_name());
                    if let Err(e) = ws.send(Message::Text(msg)).await {
                        warn!("  Upload WS send error: {e}");
                        break;
                    }
                }
                msg_opt = ws.next() => {
                    let Some(msg_res) = msg_opt else {
                        info!("  Upload WS closed by phone");
                        break;
                    };
                    match msg_res {
                        Ok(Message::Text(text)) => {
                            info!("  -> Upload WS RX ({}B): {}", text.len(), text.chars().take(400).collect::<String>());
                            if let Some((kind, seq, cmd, json_str)) = parse_ws_command(&text) {
                                if kind == "ack" && cmd == "versionNegotiation" {
                                    negotiated = true;
                                    // Flush any already-queued tasks immediately
                                    while let Ok(task) = rx_guard.try_recv() {
                                        let msg = format!(
                                            r#"action:1:sendRequest?{{"taskId":"{}","isMessageSend":"true","messageId":"msg_{}"}}"#,
                                            task.task_id, task.task_id
                                        );
                                        info!("  <- Upload WS TX sendRequest (bigmessage): {}", task.summary_name());
                                        let _ = ws.send(Message::Text(msg)).await;
                                    }
                                } else if kind == "action" && cmd == "status" {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(json_str) {
                                        let tid = v.get("taskId").and_then(|t| t.as_str()).unwrap_or("");
                                        let st = v.get("type").and_then(|t| t.as_i64()).unwrap_or(-1);
                                        let ack = format!(r#"ack:{seq}:status?{{"taskId":"{tid}"}}"#);
                                        let _ = ws.send(Message::Text(ack)).await;
                                        if st == 1 {
                                            info!("  *** PHONE CONFIRMED FILE RECEIVED! *** taskId={tid}");
                                            let _ = std::process::Command::new("notify-send")
                                                .args(["-a", "O+ Connect", "File Sent to Phone", "Saved to /storage/emulated/0/Download/OPPO Connect/"])
                                                .spawn();
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Message::Ping(p)) => {
                            let _ = ws.send(Message::Pong(p)).await;
                        }
                        Ok(Message::Close(_)) => break,
                        Ok(_) => {}
                        Err(e) => {
                            warn!("  Upload WS read error: {e}");
                            break;
                        }
                    }
                }
            }
        }
        return Ok(());
    }

    // Handle HTTP GET `/download?taskId=...&fileId=...` or `/bigmessage?taskId=...`
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let task_id = parse_query_param(query, "taskId").unwrap_or_default();
    let req_nd_zip = req_str.lines().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        lower.strip_prefix("nd_zip:").map(|v| v.trim().to_string())
    });

    if path.starts_with("/bigmessage") {
        if let Some(task) = tasks.lock().await.get(&task_id).cloned() {
            let body = task.manifest_json();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).await?;
            tls.flush().await?;
            return Ok(());
        }
    } else if path.starts_with("/download") {
        let file_id = parse_query_param(query, "fileId").unwrap_or_default();
        if let Some(task) = tasks.lock().await.get(&task_id).cloned() {
            let item = task
                .files
                .iter()
                .find(|f| f.file_id == file_id)
                .unwrap_or(&task.files[0]);
            let start = Instant::now();
            // If phone explicitly asks for `nd_zip: false`, stream raw file; otherwise wrap in store ZIP
            let use_zip = !matches!(req_nd_zip.as_deref(), Some("false") | Some("0"));
            info!(
                "  Upload HTTP serving {:?} ({}B, nd_zip_req={:?}, use_zip={use_zip})",
                item.file_name, item.size, req_nd_zip
            );
            if !use_zip {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nnd_zip: false\r\nConnection: close\r\n\r\n",
                    item.size
                );
                tls.write_all(hdr.as_bytes()).await?;
                let mut f = tokio::fs::File::open(&item.local_path).await?;
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut sent: u64 = 0;
                loop {
                    let n = f.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    tls.write_all(&buf[..n]).await?;
                    sent += n as u64;
                }
                tls.flush().await?;
                let secs = start.elapsed().as_secs_f64().max(0.001);
                info!(
                    "  *** UPLOAD STREAMED RAW! *** {:?} ({sent}B in {:.2}s, {:.1} MB/s)",
                    item.file_name,
                    secs,
                    (sent as f64 / (1024.0 * 1024.0)) / secs
                );
                return Ok(());
            } else {
                // Build a temporary method=store ZIP so Content-Length is exact
                let zip_tmp = std::env::temp_dir().join(format!("oshare_tx_{}_{}.zip", task.task_id, item.file_id));
                let local_p = item.local_path.clone();
                let fname = item.file_name.clone();
                let zip_p_c = zip_tmp.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let zf = File::create(&zip_p_c)?;
                    let mut zw = zip::ZipWriter::new(BufWriter::with_capacity(IO_BUF_SIZE, zf));
                    let opts = zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored);
                    zw.start_file(fname, opts)?;
                    let mut src = BufReader::with_capacity(IO_BUF_SIZE, File::open(&local_p)?);
                    std::io::copy(&mut src, &mut zw)?;
                    zw.finish()?;
                    Ok(())
                })
                .await??;

                let zip_len = fs::metadata(&zip_tmp)?.len();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {zip_len}\r\nnd_zip: true\r\nConnection: close\r\n\r\n"
                );
                tls.write_all(hdr.as_bytes()).await?;
                let mut f = tokio::fs::File::open(&zip_tmp).await?;
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut sent: u64 = 0;
                loop {
                    let n = f.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    tls.write_all(&buf[..n]).await?;
                    sent += n as u64;
                }
                tls.flush().await?;
                let _ = fs::remove_file(&zip_tmp);
                let secs = start.elapsed().as_secs_f64().max(0.001);
                info!(
                    "  *** UPLOAD STREAMED ZIP! *** {:?} ({sent}B in {:.2}s, {:.1} MB/s)",
                    item.file_name,
                    secs,
                    (sent as f64 / (1024.0 * 1024.0)) / secs
                );
                return Ok(());
            }
        }
    }

    let _ = tls
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    Ok(())
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(v.to_string())
        } else {
            None
        }
    })
}

fn guess_mime(file_name: &str) -> &'static str {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") || lower.ends_with(".png") || lower.ends_with(".webp") {
        "image/*"
    } else if lower.ends_with(".mp4") || lower.ends_with(".mkv") || lower.ends_with(".mov") {
        "video/*"
    } else if lower.ends_with(".mp3") || lower.ends_with(".flac") || lower.ends_with(".wav") {
        "audio/*"
    } else if lower.ends_with(".apk") {
        "application/vnd.android.package-archive"
    } else {
        "application/octet-stream"
    }
}

/// Spawn an mTLS WebSocket client to the phone's OShare transfer server (`wss://<ws_ip>:<ws_port>/websocket`).
/// Returns a sender channel so CLI commands (`get <phone_path>`) can send `downloadRequest` messages on it.
pub fn spawn_ws_client(
    ws_ip: String,
    ws_port: u16,
    init_info: OShareInitInfo,
    initial_commands: Vec<String>,
) -> mpsc::UnboundedSender<String> {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        if let Err(e) = run_ws_client(&ws_ip, ws_port, &init_info, cmd_rx, initial_commands).await {
            warn!("OShare WS client ({ws_ip}:{ws_port}) ended with error: {e}");
        }
    });
    cmd_tx
}

async fn run_ws_client(
    ws_ip: &str,
    ws_port: u16,
    init_info: &OShareInitInfo,
    mut ext_rx: mpsc::UnboundedReceiver<String>,
    initial_commands: Vec<String>,
) -> Result<()> {
    let tls_cfg = build_mtls_config(init_info)?;
    let connector = TlsConnector::from(tls_cfg.clone());

    info!("OShare WS: connecting TCP to {ws_ip}:{ws_port}...");
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TcpStream::connect((ws_ip, ws_port)),
    )
    .await
    .map_err(|_| anyhow!("TCP connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    info!("OShare WS: TCP connected, starting mTLS handshake (SNI=localhost)...");
    let server_name = ServerName::try_from("localhost")?;
    let tls_stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("mTLS handshake timeout"))??;
    info!("OShare WS: mTLS handshake OK! Sending WebSocket Upgrade...");

    let req = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri("wss://localhost/websocket")
        .header("Host", format!("{ws_ip}:{ws_port}"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .body(())?;

    let (mut ws_stream, resp) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio_tungstenite::client_async(req, tls_stream),
    )
    .await
    .map_err(|_| anyhow!("WebSocket Upgrade timeout"))??;
    info!(
        "*** OSHARE WEBSOCKET CONNECTED! *** ({ws_ip}:{ws_port}, status={})",
        resp.status()
    );

    let (ws_tx, mut ws_rx) = mpsc::unbounded_channel::<String>();
    let active_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut queued_after_neg = initial_commands;
    let mut negotiated = false;

    loop {
        tokio::select! {
            Some(ext_msg) = ext_rx.recv() => {
                if negotiated {
                    let _ = ws_tx.send(ext_msg);
                } else {
                    queued_after_neg.push(ext_msg);
                }
            }
            Some(outbound) = ws_rx.recv() => {
                info!("  <- OShare WS TX: {outbound}");
                if let Err(e) = ws_stream.send(Message::Text(outbound)).await {
                    warn!("  OShare WS send error: {e}");
                    break;
                }
            }
            msg_opt = ws_stream.next() => {
                let Some(msg_res) = msg_opt else {
                    info!("  OShare WS stream ended");
                    break;
                };
                match msg_res {
                    Ok(Message::Text(text)) => {
                        info!(
                            "  -> OShare WS RX text ({}B): {}",
                            text.len(),
                            text.chars().take(600).collect::<String>()
                        );
                        if let Some((kind, seq, cmd, json_str)) = parse_ws_command(&text) {
                            info!("  OShare WS parsed: kind={kind} seq={seq} cmd={cmd}");
                            match (kind, cmd) {
                                ("action", "versionNegotiation") => {
                                    let ack = format!(
                                        r#"ack:{seq}:versionNegotiation?{{"protocolVersion":4,"version":2}}"#
                                    );
                                    let _ = ws_tx.send(ack);
                                    negotiated = true;
                                    for pending in queued_after_neg.drain(..) {
                                        let _ = ws_tx.send(pending);
                                    }
                                }
                                ("ack", "downloadRequest") => {
                                    // Phone responded to our `get <phone_path>` with `taskId` & `file` list!
                                    let seq_owned = seq.to_string();
                                    let json_owned = json_str.to_string();
                                    let tls_clone = tls_cfg.clone();
                                    let dl_ip = if init_info.ip.is_empty() {
                                        ws_ip.to_string()
                                    } else {
                                        init_info.ip.clone()
                                    };
                                    let mut ports = vec![ws_port];
                                    if init_info.port > 0 && init_info.port != ws_port {
                                        ports.push(init_info.port);
                                    }
                                    let tx_clone = ws_tx.clone();
                                    tokio::spawn(async move {
                                        handle_send_request_task(
                                            seq_owned,
                                            json_owned,
                                            tls_clone,
                                            dl_ip,
                                            ports,
                                            tx_clone,
                                            false,
                                        )
                                        .await;
                                    });
                                }
                                ("action", "cancel") | ("action", "status") => {
                                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(json_str) {
                                        let is_cancel = cmd == "cancel"
                                            || matches!(v.get("type").and_then(|t| t.as_i64()), Some(2) | Some(3) | Some(100) | Some(101));
                                        if is_cancel {
                                            if let Some(tid) = v.get("taskId").and_then(|t| {
                                                t.as_str().map(str::to_string).or_else(|| t.as_i64().map(|n| n.to_string()))
                                            }) {
                                                if let Some(handle) = active_tasks.lock().await.remove(&tid) {
                                                    info!("  OShare WS: aborting cancelled task {tid}");
                                                    handle.abort();
                                                }
                                                let ack = format!(r#"ack:{seq}:{cmd}?{{"taskId":"{tid}"}}"#);
                                                let _ = ws_tx.send(ack);
                                            }
                                        }
                                    }
                                }
                                ("action", "sendRequest") => {
                                    let seq_owned = seq.to_string();
                                    let json_owned = json_str.to_string();
                                    let tid_for_map = serde_json::from_str::<serde_json::Value>(json_str)
                                        .ok()
                                        .and_then(|v| {
                                            v.get("taskId").and_then(|t| {
                                                t.as_str().map(str::to_string).or_else(|| t.as_i64().map(|n| n.to_string()))
                                            })
                                        })
                                        .unwrap_or_default();
                                    let tls_clone = tls_cfg.clone();
                                    let dl_ip = if init_info.ip.is_empty() {
                                        ws_ip.to_string()
                                    } else {
                                        init_info.ip.clone()
                                    };
                                    let mut ports = vec![ws_port];
                                    if init_info.port > 0 && init_info.port != ws_port {
                                        ports.push(init_info.port);
                                    }
                                    let tx_clone = ws_tx.clone();
                                    let tasks_clone = active_tasks.clone();
                                    let tid_cleanup = tid_for_map.clone();
                                    let handle = tokio::spawn(async move {
                                        handle_send_request_task(
                                            seq_owned,
                                            json_owned,
                                            tls_clone,
                                            dl_ip,
                                            ports,
                                            tx_clone,
                                            true,
                                        )
                                        .await;
                                        if !tid_cleanup.is_empty() {
                                            tasks_clone.lock().await.remove(&tid_cleanup);
                                        }
                                    });
                                    if !tid_for_map.is_empty() {
                                        active_tasks.lock().await.insert(tid_for_map, handle);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Message::Binary(bin)) => {
                        info!(
                            "  -> OShare WS RX binary ({}B): hex={}",
                            bin.len(),
                            hex::encode(&bin[..bin.len().min(64)])
                        );
                    }
                    Ok(Message::Ping(p)) => {
                        let _ = ws_stream.send(Message::Pong(p)).await;
                    }
                    Ok(Message::Close(frame)) => {
                        info!("  OShare WS closed by phone: {:?}", frame);
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("  OShare WS read error: {e}");
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_send_request_task(
    seq: String,
    json_str: String,
    tls_cfg: Arc<ClientConfig>,
    dl_ip: String,
    ports_to_try: Vec<u16>,
    ws_tx: mpsc::UnboundedSender<String>,
    send_accept_ack: bool,
) {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&json_str) else {
        warn!("  OShare sendRequest invalid JSON: {json_str}");
        return;
    };

    let task_id = val
        .get("taskId")
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default();

    let is_big = val
        .get("isMessageSend")
        .and_then(|v| v.as_str().map(|s| s == "true").or_else(|| v.as_bool()))
        .unwrap_or(false);
    if is_big {
        if let Some(msg_id) = val.get("messageId").and_then(|v| v.as_str()) {
            let big_path = format!("/bigmessage?taskId={task_id}&messageId={msg_id}");
            for &port in &ports_to_try {
                info!("  OShare fetching bigmessage: https://{dl_ip}:{port}{big_path}");
                match https_get_bytes(tls_cfg.clone(), &dl_ip, port, &big_path).await {
                    Ok(bytes) => {
                        let big_text = String::from_utf8_lossy(&bytes);
                        info!(
                            "  -> OShare bigmessage ({}B): {}",
                            bytes.len(),
                            big_text.chars().take(600).collect::<String>()
                        );
                        if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            val = parsed;
                        }
                        break;
                    }
                    Err(e) => {
                        warn!("  OShare bigmessage fetch failed on :{port}: {e}");
                    }
                }
            }
        }
    }

    let files_opt = val
        .get("file")
        .or_else(|| val.get("files"))
        .or_else(|| val.get("fileModels"))
        .or_else(|| val.get("fileList"))
        .and_then(|v| v.as_array())
        .cloned();

    let Some(files) = files_opt else {
        warn!("  OShare sendRequest had no file array: {val}");
        return;
    };

    if send_accept_ack && !task_id.is_empty() {
        let ack = format!(r#"ack:{seq}:sendRequest?{{"taskId":"{task_id}","type":1}}"#);
        let _ = ws_tx.send(ack);
    }

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DOWNLOADS));
    let mut handles = Vec::with_capacity(files.len());

    for f in files {
        let file_id = f
            .get("fileId")
            .or_else(|| f.get("id"))
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .unwrap_or_default();
        let raw_name = f
            .get("fileName")
            .or_else(|| f.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("oshare_file.bin");
        let safe_name = PathBuf::from(raw_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("oshare_file.bin")
            .to_string();
        let is_folder = f
            .get("isFolder")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if task_id.is_empty() || file_id.is_empty() {
            warn!("  OShare WS file entry missing taskId/fileId: {f}");
            continue;
        }

        let sem_c = sem.clone();
        let tls_c = tls_cfg.clone();
        let ip_c = dl_ip.clone();
        let ports_c = ports_to_try.clone();
        let task_c = task_id.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire().await.ok()?;
            let path = format!("/download?taskId={task_c}&fileId={file_id}");
            for &port in &ports_c {
                let start = Instant::now();
                info!("  OShare HTTPS GET https://{ip_c}:{port}{path} -> {safe_name:?} (nd_zip={is_folder})");
                match https_download_file(tls_c.clone(), &ip_c, port, &path, &safe_name, is_folder).await {
                    Ok((dest, bytes)) => {
                        let secs = start.elapsed().as_secs_f64().max(0.001);
                        let mb_s = (bytes as f64 / (1024.0 * 1024.0)) / secs;
                        info!(
                            "  *** OSHARE DOWNLOADED! *** {safe_name:?} ({bytes}B in {:.2}s, {:.1} MB/s) -> {:?}",
                            secs, mb_s, dest
                        );
                        return Some((safe_name, bytes));
                    }
                    Err(e) => {
                        warn!("  OShare HTTPS download failed on :{port} for {safe_name:?}: {e}");
                    }
                }
            }
            warn!("  Failed to download {safe_name:?} on all ports");
            None
        }));
    }

    let mut ok_files: Vec<(String, u64)> = Vec::new();
    for h in handles {
        if let Ok(Some(res)) = h.await {
            ok_files.push(res);
        }
    }

    if !task_id.is_empty() && !ok_files.is_empty() {
        let finish = format!(r#"action:0:status?{{"taskId":"{task_id}","type":1}}"#);
        let _ = ws_tx.send(finish);
        if ok_files.len() == 1 {
            notify_file_received(&ok_files[0].0, ok_files[0].1);
        } else {
            let total: u64 = ok_files.iter().map(|(_, b)| *b).sum();
            notify_file_received(&format!("{} files", ok_files.len()), total);
        }
    }
}

/// Parse `action:<seq>:<cmd>?<json>` or `ack:<seq>:<cmd>?<json>`.
fn parse_ws_command(text: &str) -> Option<(&str, &str, &str, &str)> {
    let (header, json_str) = text.split_once('?')?;
    let mut parts = header.splitn(3, ':');
    let kind = parts.next()?;
    let seq = parts.next()?;
    let cmd = parts.next()?;
    Some((kind, seq, cmd, json_str))
}

/// Fetch small control payloads (e.g. `/bigmessage`) from the phone's mTLS HTTPS server.
pub async fn https_get_bytes(
    tls_cfg: Arc<ClientConfig>,
    ip: &str,
    port: u16,
    path: &str,
) -> Result<Vec<u8>> {
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect((ip, port)).await?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from("localhost")?;
    let mut tls = connector.connect(server_name, tcp).await?;

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         User-Agent: OplusDeviceSpace/1.0\r\n\
         Accept: */*\r\n\
         Connection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut header_buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            bail!("EOF before HTTP headers completed");
        }
        header_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_crlf_crlf(&header_buf) {
            break pos;
        }
        if header_buf.len() > 65536 {
            bail!("HTTP response headers too large");
        }
    };

    let headers_str = String::from_utf8_lossy(&header_buf[..header_end]).into_owned();
    let status_line = headers_str.lines().next().unwrap_or("");
    if !status_line.contains("200") {
        bail!("HTTP GET {path} failed: {status_line:?}");
    }
    let is_chunked = is_chunked_encoding(&headers_str);
    let content_length = parse_content_length(&headers_str);

    let initial_body = &header_buf[header_end + 4..];
    let mut out = Vec::new();
    if is_chunked {
        stream_chunked_to_writer(&mut tls, initial_body, &mut out).await?;
    } else {
        stream_fixed_to_writer(&mut tls, initial_body, content_length, &mut out).await?;
    }
    Ok(out)
}

/// High-throughput streaming mTLS HTTPS downloader into `~/Downloads/O+Connect/`.
/// - Uses 256 KB read/write buffers + `TCP_NODELAY`.
/// - Requests `nd_zip: false` for single files to avoid redundant ZIP wrapping & 2x disk writes.
/// - Streams both `Content-Length` and `Transfer-Encoding: chunked` directly to disk (constant RAM).
/// - Automatically extracts if the phone still wraps the payload in a ZIP container (`PK\x03\x04`).
pub async fn https_download_file(
    tls_cfg: Arc<ClientConfig>,
    ip: &str,
    port: u16,
    path: &str,
    file_name: &str,
    need_zip: bool,
) -> Result<(PathBuf, u64)> {
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect((ip, port)).await?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from("localhost")?;
    let mut tls = connector.connect(server_name, tcp).await?;

    let nd_zip_val = if need_zip { "true" } else { "false" };
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         User-Agent: OplusDeviceSpace/1.0\r\n\
         Accept: */*\r\n\
         nd_zip: {nd_zip_val}\r\n\
         Connection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;

    let mut header_buf = Vec::with_capacity(4096);
    let mut hdr_chunk = [0u8; 8192];
    let header_end = loop {
        let n = tls.read(&mut hdr_chunk).await?;
        if n == 0 {
            bail!("EOF before HTTP headers completed");
        }
        header_buf.extend_from_slice(&hdr_chunk[..n]);
        if let Some(pos) = find_crlf_crlf(&header_buf) {
            break pos;
        }
        if header_buf.len() > 65536 {
            bail!("HTTP response headers too large");
        }
    };

    let headers_str = String::from_utf8_lossy(&header_buf[..header_end]).into_owned();
    let status_line = headers_str.lines().next().unwrap_or("");
    if !status_line.contains("200") {
        bail!("HTTP download failed: {status_line:?}");
    }
    let is_chunked = is_chunked_encoding(&headers_str);
    let content_length = parse_content_length(&headers_str);
    let resp_nd_zip = headers_str.lines().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        lower.strip_prefix("nd_zip:").map(|v| v.trim().to_string())
    });

    let dl_dir = download_dir();
    fs::create_dir_all(&dl_dir)?;
    let tmp_path = dl_dir.join(format!(".{file_name}.oshare.part"));
    // Guard removes `.oshare.part` automatically on error, early EOF, or task abort (cancel).
    struct TempFileGuard(Option<PathBuf>);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));

    let file = File::create(&tmp_path)?;
    let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, file);

    let initial_body = &header_buf[header_end + 4..];
    let total_bytes = if is_chunked {
        stream_chunked_to_writer(&mut tls, initial_body, &mut writer).await?
    } else {
        stream_fixed_to_writer(&mut tls, initial_body, content_length, &mut writer).await?
    };
    writer.flush()?;
    drop(writer);

    // Check whether the phone wrapped the response in a ZIP container (`PK\x03\x04`).
    // Only unwrap when the phone signaled `nd_zip: true` (or omitted it and the file itself isn't a `.zip`).
    let mut magic = [0u8; 4];
    let starts_with_pk = File::open(&tmp_path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"PK\x03\x04";
    let should_unzip = starts_with_pk
        && match resp_nd_zip.as_deref() {
            Some("false") | Some("0") => false,
            Some("true") | Some("1") => true,
            _ => need_zip || !file_name.to_ascii_lowercase().ends_with(".zip"),
        };

    if should_unzip {
        if let Ok(zf) = File::open(&tmp_path) {
            if let Ok(mut archive) = zip::ZipArchive::new(zf) {
                let mut extracted_bytes: u64 = 0;
                let mut last_path = dl_dir.join(file_name);
                for i in 0..archive.len() {
                    if let Ok(mut entry) = archive.by_index(i) {
                        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
                            continue;
                        };
                        let out_path = dl_dir.join(rel_path);
                        if entry.is_dir() {
                            let _ = fs::create_dir_all(&out_path);
                        } else {
                            if let Some(parent) = out_path.parent() {
                                let _ = fs::create_dir_all(parent);
                            }
                            if let Ok(out_file) = File::create(&out_path) {
                                let mut out_w = BufWriter::with_capacity(IO_BUF_SIZE, out_file);
                                if let Ok(n) = std::io::copy(&mut entry, &mut out_w) {
                                    let _ = out_w.flush();
                                    extracted_bytes += n;
                                    last_path = out_path;
                                }
                            }
                        }
                    }
                }
                if extracted_bytes > 0 {
                    drop(tmp_guard);
                    return Ok((last_path, extracted_bytes));
                }
            }
        }
    }

    let dest_path = dl_dir.join(file_name);
    fs::rename(&tmp_path, &dest_path)?;
    tmp_guard.0 = None;
    Ok((dest_path, total_bytes))
}

async fn stream_fixed_to_writer<R, W>(
    reader: &mut R,
    initial: &[u8],
    content_length: Option<u64>,
    writer: &mut W,
) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: Write,
{
    let mut total: u64 = 0;
    if !initial.is_empty() {
        let take = match content_length {
            Some(cl) => (cl as usize).min(initial.len()),
            None => initial.len(),
        };
        writer.write_all(&initial[..take])?;
        total += take as u64;
    }
    let mut buf = vec![0u8; IO_BUF_SIZE];
    while content_length.map_or(true, |cl| total < cl) {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            if let Some(cl) = content_length {
                if total < cl {
                    bail!("Transfer cancelled/truncated: received {total}/{cl} bytes");
                }
            }
            break;
        }
        let take = match content_length {
            Some(cl) => ((cl - total) as usize).min(n),
            None => n,
        };
        writer.write_all(&buf[..take])?;
        total += take as u64;
    }
    Ok(total)
}

/// Constant-memory incremental HTTP/1.1 `Transfer-Encoding: chunked` decoder.
async fn stream_chunked_to_writer<R, W>(
    reader: &mut R,
    initial: &[u8],
    writer: &mut W,
) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: Write,
{
    let mut pending = initial.to_vec();
    let mut net_buf = vec![0u8; IO_BUF_SIZE];
    let mut total: u64 = 0;

    loop {
        // 1. Read until we have the `<hex-size>\r\n` line
        let line_end = loop {
            if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = reader.read(&mut net_buf).await?;
            if n == 0 {
                bail!("Transfer cancelled/truncated before chunked EOF ({total}B received)");
            }
            pending.extend_from_slice(&net_buf[..n]);
        };
        let size_line = std::str::from_utf8(&pending[..line_end])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let mut remaining = usize::from_str_radix(size_line, 16)?;
        pending.drain(..line_end + 2);

        if remaining == 0 {
            break;
        }

        // 2. Stream `remaining` bytes directly to `writer`
        while remaining > 0 {
            if pending.is_empty() {
                let n = reader.read(&mut net_buf).await?;
                if n == 0 {
                    bail!("Unexpected EOF inside HTTP chunk ({remaining}B left)");
                }
                let take = n.min(remaining);
                writer.write_all(&net_buf[..take])?;
                total += take as u64;
                remaining -= take;
                if take < n {
                    pending.extend_from_slice(&net_buf[take..n]);
                }
            } else {
                let take = pending.len().min(remaining);
                writer.write_all(&pending[..take])?;
                pending.drain(..take);
                total += take as u64;
                remaining -= take;
            }
        }

        // 3. Consume trailing `\r\n` after chunk payload
        while pending.len() < 2 {
            let n = reader.read(&mut net_buf).await?;
            if n == 0 {
                return Ok(total);
            }
            pending.extend_from_slice(&net_buf[..n]);
        }
        if pending.starts_with(b"\r\n") {
            pending.drain(..2);
        }
    }
    Ok(total)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_chunked_encoding(headers: &str) -> bool {
    headers.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    })
}

fn parse_content_length(headers: &str) -> Option<u64> {
    headers.lines().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        lower
            .strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

fn download_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join("Downloads").join("O+Connect")
    } else {
        PathBuf::from("/tmp/oplus-connect-downloads")
    }
}

fn notify_file_received(file_name: &str, bytes: u64) {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    let size_str = if mb >= 1.0 {
        format!("{mb:.2} MB")
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    };
    let body = format!("Saved {file_name} ({size_str}) to ~/Downloads/O+Connect/");
    let _ = std::process::Command::new("notify-send")
        .args(["-a", "O+ Connect", "File Received", &body])
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_streaming_chunked_decoder() {
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&wire[..]);
        let mut out = Vec::new();
        let n = stream_chunked_to_writer(&mut cursor, &[], &mut out)
            .await
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn test_truncated_fixed_transfer_fails() {
        let wire = b"partial";
        let mut cursor = std::io::Cursor::new(&wire[..]);
        let mut out = Vec::new();
        let err = stream_fixed_to_writer(&mut cursor, &[], Some(100), &mut out).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_truncated_chunked_transfer_fails() {
        let wire = b"5\r\nhello\r\n";
        let mut cursor = std::io::Cursor::new(&wire[..]);
        let mut out = Vec::new();
        let err = stream_chunked_to_writer(&mut cursor, &[], &mut out).await;
        assert!(err.is_err());
    }
}
