mod ble_adv;
mod cast;
mod cast_webrtc;
mod discovery;
mod usb_cast;
mod usb_tun;
mod clipboard;
mod databus;
mod notifications;
mod oaf;
mod oshare;
mod oshare_transfer;
mod qr;
mod scp;
mod store;
mod ukey2;

use clap::Parser;
use prost::Message;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixListener, UnixStream};
use tokio::sync::RwLock;
use tracing::{error, info, warn};

type SharedKsc = Arc<RwLock<Option<Vec<u8>>>>;
type SharedStore = Arc<RwLock<store::PairedDeviceStore>>;

static OSHARE_RX_TX: std::sync::OnceLock<tokio::sync::broadcast::Sender<String>> =
    std::sync::OnceLock::new();
static DATABUS_RX_TX: std::sync::OnceLock<tokio::sync::broadcast::Sender<String>> =
    std::sync::OnceLock::new();
static DATABUS_REPLAY_CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

#[derive(Parser, Debug)]
#[command(name = "oplus-connectd", about = "Clean-room Linux O+ Connect daemon")]
struct Args {
    /// Local LAN IPv4 address reachable by the ColorOS phone
    #[arg(long, default_value = "192.168.1.138")]
    ip: String,

    /// TCP probe port (0x27a6)
    #[arg(long, default_value_t = 10150)]
    probe_port: u16,

    /// SCP LAN TCP port (0x27a8)
    #[arg(long, default_value_t = 10152)]
    scp_port: u16,

    /// Heartbeat TCP port
    #[arg(long, default_value_t = 10155)]
    heartbeat_port: u16,

    /// Current Wi-Fi SSID
    #[arg(long, default_value = "KATELYN16_5G")]
    ssid: String,

    /// Display name shown on the phone
    #[arg(long, default_value = "Miyabi")]
    name: String,

    /// QR device type integer (6=PC, 11=MACBOOK, 12=IMAC)
    #[arg(long, default_value_t = 11)]
    d_type: i32,

    /// QR protocol version integer
    #[arg(long, default_value_t = 1)]
    ver: i32,

    /// Send a single CLI command to a running oplus-connectd via its Unix control socket and exit
    #[arg(long)]
    send: Option<String>,

    /// Control Unix socket path
    #[arg(long, default_value = "/tmp/oplus-connectd.sock")]
    ctl_sock: String,

    /// Base QR URL
    #[arg(long, default_value = qr::DEFAULT_QR_BASE_URL)]
    base_url: String,
}

async fn handle_scp_client(
    mut stream: TcpStream,
    pc_name: String,
    shared_ksc: SharedKsc,
    device_store: SharedStore,
) {
    let peer = stream.peer_addr().ok();
    info!("SCP TCP connection accepted from {:?}", peer);
    let mut rx_buf = Vec::with_capacity(65536);
    let mut tmp = vec![0u8; 65536];
    let mut ukey2_state: Option<ukey2::Ukey2Server> = None;
    let mut session_keys: Option<ukey2::Ukey2SessionKeys> = None;
    let mut peer_device_name = String::new();
    let mut peer_model_id = String::new();

    loop {
        match stream.read(&mut tmp).await {
            Ok(0) => {
                info!("SCP peer {:?} closed connection", peer);
                break;
            }
            Ok(n) => {
                rx_buf.extend_from_slice(&tmp[..n]);
                while let Some((frame, consumed)) = scp::ScpFrame::parse(&rx_buf) {
                    rx_buf.drain(..consumed);
                    let is_enc = (frame.b1 & 0x08) != 0;
                    let struct_type = frame.b1 & 0x03;
                    info!(
                        "SCP RX frame: b0=0x{:02x} b1=0x{:02x} enc={} struct={} flags=0x{:04x} sid=0x{:08x} payload={}B",
                        frame.b0,
                        frame.b1,
                        is_enc,
                        struct_type,
                        frame.flags_or_type,
                        frame.session_id,
                        frame.payload.len()
                    );
                    let payload_bytes: Vec<u8> = if is_enc {
                        if let Some(ref keys) = session_keys {
                            match keys.decrypt_scp(&frame.payload) {
                                Ok((pt, which_key)) => {
                                    info!(
                                        "  *** DECRYPTED SCP PAYLOAD ({}B, using {}) ***",
                                        pt.len(),
                                        which_key
                                    );
                                    pt
                                }
                                Err(e) => {
                                    warn!("  Decrypt failed: {e} raw={}", hex::encode(&frame.payload));
                                    continue;
                                }
                            }
                        } else {
                            warn!("  Encrypted frame received before UKEY2 finished!");
                            continue;
                        }
                    } else {
                        frame.payload.clone()
                    };
                    if struct_type != 0 {
                        let text = String::from_utf8_lossy(&payload_bytes);
                        info!(
                            "  -> RAW/INTERACT (struct={}): text={:?} hex={}",
                            struct_type,
                            text,
                            hex::encode(&payload_bytes)
                        );
                        if payload_bytes == b"interact hello"
                            || payload_bytes == b"reconnect interact hello"
                        {
                            if let Some(ref keys) = session_keys {
                                match keys.encrypt_scp(b"accept", false) {
                                    Ok(ct) => {
                                        let resp = scp::ScpFrame {
                                            b0: frame.b0,
                                            b1: frame.b1 | 0x0c, // enc=1, isServer=1, preserve struct_type=1
                                            flags_or_type: 0,
                                            reserved: 0,
                                            session_id: frame.session_id,
                                            payload: ct,
                                        }
                                        .encode();
                                        info!("  <- TX Encrypted PairAction 'accept' ({}B)", resp.len());
                                        let _ = stream.write_all(&resp).await;
                                        // ColorOS CloudProbeConnection listens on phone_ip:10153 (0x27a9)
                                        // for 2 seconds right after 'accept' to verify bidirectional LAN reachability.
                                        if let Some(peer_addr) = peer {
                                            let phone_ip = peer_addr.ip();
                                            tokio::spawn(async move {
                                                for attempt in 1..=6 {
                                                    match tokio::net::TcpStream::connect((phone_ip, 10153)).await {
                                                        Ok(_probe_stream) => {
                                                            info!("  -> CloudProbe TCP connected to {}:10153 (attempt {})!", phone_ip, attempt);
                                                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                                            break;
                                                        }
                                                        Err(e) => {
                                                            if attempt == 6 {
                                                                warn!("  CloudProbe to {}:10153 failed after 6 attempts: {}", phone_ip, e);
                                                            }
                                                            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                                                        }
                                                    }
                                                }
                                            });
                                        }
                                    }
                                    Err(e) => warn!("  Failed encrypting 'accept': {e}"),
                                }
                            }
                        }
                        continue;
                    }
                    match scp::ScpWrapData::decode(payload_bytes.as_slice()) {
                        Ok(wrap) => {
                            info!("  ScpWrapData: msg_type={}, data={}B", wrap.msg_type, wrap.data.len());
                            match wrap.msg_type {
                                scp::msg_type::HELLO => {
                                    if let Ok(hello) = scp::ScpHelloData::decode(wrap.data.as_slice()) {
                                        info!("  -> ScpHelloData: {:?}", hello);
                                        let resp = scp::build_hello_response(&frame, &hello);
                                        info!("  <- TX Server HELLO ({}B)", resp.len());
                                        let _ = stream.write_all(&resp).await;
                                    }
                                }
                                scp::msg_type::SYNC => {
                                    if let Ok(sync) = scp::ScpSyncData::decode(wrap.data.as_slice()) {
                                        info!("  -> ScpSyncData: {:?}", sync);
                                        peer_device_name = sync.device_name.clone();
                                        peer_model_id = sync.model_id.clone();
                                        let resp_sync = scp::ScpSyncData {
                                            device_name: pc_name.clone(),
                                            key_type: scp::key_type::UKEY2,
                                            custom_data: Vec::new(),
                                            device_type: 11,
                                            active_trigger_mode: 0,
                                            model_id: "93CA67".to_string(),
                                            link_type: 1,
                                        };
                                        let resp = scp::build_wrap_frame(
                                            &frame,
                                            scp::msg_type::SYNC,
                                            resp_sync.encode_to_vec(),
                                        );
                                        info!("  <- TX Server SYNC ({}B)", resp.len());
                                        let _ = stream.write_all(&resp).await;
                                    }
                                }
                                scp::msg_type::SYNC_SECURE => {
                                    if let Ok(sec) = scp::ScpSyncSecure::decode(wrap.data.as_slice()) {
                                        info!(
                                            "  -> *** ScpSyncSecure *** device_id={:?}, ksc={}B ({}), ksc_alias={}B ({})",
                                            sec.device_id,
                                            sec.ksc.len(),
                                            hex::encode(&sec.ksc),
                                            sec.ksc_alias.len(),
                                            hex::encode(&sec.ksc_alias)
                                        );
                                        {
                                            let mut guard = shared_ksc.write().await;
                                            *guard = Some(sec.ksc.clone());
                                        }
                                        {
                                            let mut st = device_store.write().await;
                                            let dev = store::PairedDevice {
                                                device_id: sec.device_id.to_uppercase(),
                                                device_name: peer_device_name.clone(),
                                                model_id: peer_model_id.clone(),
                                                ksc_hex: hex::encode(&sec.ksc),
                                                ksc_alias_hex: hex::encode(&sec.ksc_alias),
                                                last_ip: peer
                                                    .map(|p| p.ip().to_string())
                                                    .unwrap_or_default(),
                                                last_lan_ip: String::new(),
                                                account_digest: String::new(),
                                            };
                                            if let Err(e) = st.upsert(dev) {
                                                warn!("  Failed to persist paired device: {e}");
                                            } else {
                                                info!(
                                                    "  Persisted KSC for {} to {:?}",
                                                    sec.device_id,
                                                    store::PairedDeviceStore::default_path()
                                                );
                                            }
                                        }
                                        if let Some(ref keys) = session_keys {
                                            let resp_sec = scp::ScpSyncSecure {
                                                device_id: "001122334455".to_string(),
                                                ksc: sec.ksc.clone(),
                                                ksc_alias: sec.ksc_alias.clone(),
                                            };
                                            let wrap_pt = scp::ScpWrapData {
                                                msg_type: scp::msg_type::SYNC_SECURE,
                                                data: resp_sec.encode_to_vec(),
                                            }
                                            .encode_to_vec();
                                            match keys.encrypt_scp(&wrap_pt, false) {
                                                Ok(ct) => {
                                                    let resp = scp::build_encrypted_wrap_frame(
                                                        &frame,
                                                        scp::msg_type::SYNC_SECURE,
                                                        Vec::new(),
                                                        ct,
                                                    );
                                                    info!("  <- TX Encrypted Server SYNC_SECURE ({}B)", resp.len());
                                                    let _ = stream.write_all(&resp).await;
                                                }
                                                Err(e) => warn!("  Failed encrypting SYNC_SECURE: {e}"),
                                            }
                                        }
                                    }
                                }
                                scp::msg_type::UKEY2_INIT => {
                                    match ukey2::Ukey2Server::handle_client_init(&wrap.data) {
                                        Ok((state, server_init_bytes)) => {
                                            ukey2_state = Some(state);
                                            let resp = scp::build_wrap_frame(
                                                &frame,
                                                scp::msg_type::UKEY2_INIT,
                                                server_init_bytes,
                                            );
                                            info!("  <- TX UKEY2 ServerInit ({}B)", resp.len());
                                            let _ = stream.write_all(&resp).await;
                                        }
                                        Err(e) => warn!("  UKEY2 ClientInit error: {e}"),
                                    }
                                }
                                scp::msg_type::UKEY2_FINISHED => {
                                    if let Some(state) = ukey2_state.take() {
                                        match state.handle_client_finished(&wrap.data) {
                                            Ok(keys) => {
                                                info!(
                                                    "  *** UKEY2 HANDSHAKE SUCCEEDED! *** auth={}.. secret={}..",
                                                    hex::encode(&keys.auth_string[..8]),
                                                    hex::encode(&keys.next_protocol_secret[..8])
                                                );
                                                session_keys = Some(keys);
                                                let ack = scp::build_wrap_frame(
                                                    &frame,
                                                    scp::msg_type::UKEY2_FINISHED,
                                                    Vec::new(),
                                                );
                                                info!("  <- TX UKEY2_FINISHED ACK ({}B)", ack.len());
                                                let _ = stream.write_all(&ack).await;
                                            }
                                            Err(e) => warn!("  UKEY2 ClientFinished error: {e}"),
                                        }
                                    }
                                }
                                scp::msg_type::DISCONNECT => {
                                    if let Ok(disc) = scp::ScpDisconnectData::decode(wrap.data.as_slice()) {
                                        info!("  -> ScpDisconnectData: {:?}", disc);
                                    }
                                }
                                other => {
                                    info!("  -> msg_type={other} raw: {}", hex::encode(&wrap.data));
                                }
                            }
                        }
                        Err(e) => {
                            warn!("  Failed to decode ScpWrapData: {e} raw={}", hex::encode(&frame.payload));
                        }
                    }
                }
            }
            Err(e) => {
                warn!("SCP read error from {:?}: {}", peer, e);
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OafConnState {
    PreAuth,
    Connected,
}

async fn run_datatrans_server(
    port: u16,
    shared_ksc: SharedKsc,
    device_store: SharedStore,
    pc_name: String,
    cmd_tx: tokio::sync::broadcast::Sender<String>,
    is_connected: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    info!("OAF DataTrans TCP listener bound on 0.0.0.0:{port}");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        enable_tcp_keepalive(&stream);
        info!("*** OAF DataTrans TCP connection ACCEPTED on :{port} from {peer} ***");
        let ksc_store = shared_ksc.clone();
        let dev_store = device_store.clone();
        let friendly_name = pc_name.clone();
        let mut cmd_rx = cmd_tx.subscribe();
        let cmd_tx_c = cmd_tx.clone();
        let conn_flag = is_connected.clone();
        tokio::spawn(async move {
            conn_flag.store(true, Ordering::SeqCst);
            let _ = std::fs::write(
                "/tmp/oplus-connectd-state.json",
                format!(r#"{{"connected":true,"peer":"{}"}}"#, peer.ip()),
            );
            struct ConnGuard(Arc<AtomicBool>);
            impl Drop for ConnGuard {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::SeqCst);
                    let _ = std::fs::write("/tmp/oplus-connectd-state.json", r#"{"connected":false}"#);
                    info!("OAF DataTrans connection closed (peer disconnected)");
                }
            }
            let _conn_guard = ConnGuard(conn_flag);
            let epi_offer = oaf::build_epi_offer(
                "00112233-4455-0011-2233-445500112233",
                &friendly_name,
                10,
            );
            info!("  <- TX OAF EPI_OFFER ({}B) on :{port}", epi_offer.len());
            if let Err(e) = stream.write_all(&epi_offer).await {
                warn!("DataTrans :{port} failed sending EPI_OFFER: {e}");
                return;
            }

            let mut state = OafConnState::PreAuth;
            let mut app_cipher: Option<databus::AppCipher> = None;
            let mut peer_dev_id: Option<[u8; 6]> = None;
            let mut oshare_provider_agent_id: Option<u16> = None;
            let mut oshare_router = oshare::OShareRouter::default();
            let mut pending_oshare_raw: Vec<String> = Vec::new();
            let clip_bridge = clipboard::ClipboardBridge::new();
            let (clip_tx, mut clip_rx) =
                tokio::sync::mpsc::unbounded_channel::<clipboard::ClipboardItem>();
            let (notif_out_tx, mut notif_out_rx) =
                tokio::sync::mpsc::unbounded_channel::<notifications::OutboundNotifMsg>();
            let notif_mgr = notifications::NotificationManager::new(notif_out_tx).await;
            let mut cast_servers: std::collections::HashMap<u32, cast::OdmfSignalingServer> =
                std::collections::HashMap::new();
            let mut usb_casts: std::collections::HashMap<u32, usb_cast::UsbCastSession> =
                std::collections::HashMap::new();
            let mut pending_unlock_screen_off = false;
            let mut clip_watcher_started = false;
            let mut reassembler = oaf::TlReassembler::default();
            let mut rx_buf = Vec::with_capacity(65536);
            let mut tmp = vec![0u8; 16384];

            let mut cmd_seq: u32 = 1;

            loop {
                tokio::select! {
                    Ok(cmdline) = cmd_rx.recv() => {
                        let line = cmdline.trim();
                        if line.is_empty() {
                            continue;
                        }
                        let mut parts = line.splitn(2, ' ');
                        let verb = parts.next().unwrap_or("");
                        let arg = parts.next().unwrap_or("").trim();
                        match verb {
                            "help" | "?" => {
                                info!("Commands: root | ls [path] | recent | get <phone_path> | put <local_path> | notifs | dismiss <id|all> | reply <id> <text> | cast [pkg|stop] | disconnect | help");
                            }
                            "disconnect" => {
                                info!("Disconnecting from phone on user request (stopping active casts & closing SCP TCP)");
                                for (_, srv) in cast_servers.drain() {
                                    srv.stop();
                                }
                                for (_, usrv) in usb_casts.drain() {
                                    usrv.stop();
                                }
                                let _ = stream.shutdown().await;
                                break;
                            }
                            "cast" => {
                                if arg == "stop" || arg.starts_with("stop ") {
                                    let stop_cid = arg.strip_prefix("stop").unwrap_or("").trim().parse::<u32>().ok();
                                    let usb_stopped: Vec<usb_cast::UsbCastSession> = match stop_cid {
                                        Some(cid) => usb_casts.remove(&cid).into_iter().collect(),
                                        None => usb_casts.drain().map(|(_, v)| v).collect(),
                                    };
                                    for usrv in &usb_stopped {
                                        usrv.stop();
                                    }
                                    let to_stop: Vec<cast::OdmfSignalingServer> = match stop_cid {
                                        Some(cid) => cast_servers.remove(&cid).into_iter().collect(),
                                        None => cast_servers.drain().map(|(_, v)| v).collect(),
                                    };
                                    if to_stop.is_empty() && usb_stopped.is_empty() {
                                        info!("No active cast session (cid={stop_cid:?}).");
                                    } else {
                                        let remaining_casts = cast_servers.len();
                                if !cast_servers.contains_key(&0) {
                                    pending_unlock_screen_off = false;
                                }
                                        for srv in to_stop {
                                            let cid = srv.client_id;
                                            srv.stop();
                                            // Only send global Oplus_Cast `cast_disconnect` when stopping the primary
                                            // mirror (cid=0) or the last active cast window; sending it while cid=0 is
                                            // still open causes ColorOS CastManagerService to reset cast state and pause media.
                                            if cid == 0 || remaining_casts == 0 {
                                                if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                                                    let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                    let now_ms = std::time::SystemTime::now()
                                                        .duration_since(std::time::UNIX_EPOCH)
                                                        .map(|d| d.as_millis() as u64)
                                                        .unwrap_or(1);
                                                    let msg = cast::build_cast_disconnect(pc_id, peer_id, cid, now_ms);
                                                    if let Ok(enc) = cipher.encrypt_frame(&msg.encode()) {
                                                        let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                                        let _ = stream.write_all(&frame).await;
                                                        info!("  <- TX Oplus_Cast disconnect (client_id={cid}, {}B)", frame.len());
                                                    }
                                                }
                                            } else {
                                                info!("  Closed secondary cast cid={cid} via ODMF bye only ({remaining_casts} cast(s) still active)");
                                            }
                                        }
                                    }
                                } else if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                                    // Parse optional `--cid <N>` prefix: `cast [--cid N] [component]`
                                    let (client_id_u32, component) = if let Some(rest) = arg.strip_prefix("--cid ") {
                                        let mut sp = rest.splitn(2, ' ');
                                        let cid = sp.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                                        let comp = sp.next().unwrap_or("").trim().to_string();
                                        (cid, comp)
                                    } else {
                                        (0u32, arg.to_string())
                                    };
                                    if let Some(old) = cast_servers.remove(&client_id_u32) {
                                        old.stop();
                                    }
                                    if let Some(old_usb) = usb_casts.remove(&client_id_u32) {
                                        old_usb.stop();
                                    }
                                    let client_id = client_id_u32 as i32;
                                    let local_ip = stream
                                        .local_addr()
                                        .map(|a| a.ip().to_string())
                                        .unwrap_or_else(|_| "192.168.1.138".to_string());
                                    if local_ip == "127.0.0.1" {
                                        match usb_cast::start_usb_cast(client_id_u32, &component).await {
                                            Ok(sess) => {
                                                info!("  *** USB cast started via scrcpy-server -> /tmp/oplus-cast-video-{client_id_u32}.sock ***");
                                                usb_casts.insert(client_id_u32, sess);
                                            }
                                            Err(e) => warn!("Failed to start USB scrcpy-server cast: {e}"),
                                        }
                                        continue;
                                    }
                                    match cast::OdmfSignalingServer::start(client_id, component.clone()).await {
                                        Ok(srv) => {
                                            maybe_adb_reverse_usb_port(&local_ip, srv.port).await;
                                            let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                            let now_ms = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_millis() as u64)
                                                .unwrap_or(1);
                                            let m1 = cast::build_cast_send_parameters(pc_id, peer_id, &component, now_ms);
                                            let m2 = cast::build_cast_rsp_odmf_key(
                                                pc_id,
                                                peer_id,
                                                &local_ip,
                                                srv.port,
                                                &srv.auth_info,
                                                client_id,
                                                &component,
                                                now_ms + 1,
                                            );
                                            let audio_path = cast_webrtc::current_audio_output_path();
                                            let m3 = cast::build_cast_audio_output_path(
                                                pc_id,
                                                peer_id,
                                                audio_path,
                                                now_ms + 2,
                                            );
                                            let m4 = cast::build_cast_accept_pc_control(
                                                pc_id,
                                                peer_id,
                                                client_id,
                                                now_ms + 3,
                                            );
                                            for (lbl, m) in [
                                                ("pc_devicetype_supportodmf", m1),
                                                ("rsp_odmf_key", m2),
                                                (audio_path, m3),
                                                ("pc_control(accept_pc_control)", m4),
                                            ] {
                                                if let Ok(enc) = cipher.encrypt_frame(&m.encode()) {
                                                    let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                                    let _ = stream.write_all(&frame).await;
                                                    info!("  <- TX Oplus_Cast `{lbl}` (cid={client_id}, port={}, {}B)", srv.port, frame.len());
                                                }
                                            }
                                            if client_id_u32 == 0 {
                                                let started_locked = cast_webrtc::is_phone_screen_off_or_locked();
                                                if started_locked {
                                                    pending_unlock_screen_off = true;
                                                    srv.trigger_unlock_prompt();
                                                    info!("  Cast cid=0 started while phone is locked/off — armed auto-keypad swipe & post-unlock CastScreenOff");
                                                } else {
                                                    pending_unlock_screen_off = false;
                                                    info!("  Cast cid=0 started while phone is unlocked — leaving unlocked (ColorOS CastManagerService handles non-locking screen-off)");
                                                }
                                            }
                                            cast_servers.insert(client_id_u32, srv);
                                        }
                                        Err(e) => warn!("Failed to start OdmfSignalingServer: {e}"),
                                    }
                                } else {
                                    warn!("DataBus not ready yet — wait for phone connection");
                                }
                            }
                            "audio" => {
                                cast_webrtc::set_audio_output_mode(arg);
                                let mode = match arg {
                                    "phone" => "phone_audio_output",
                                    "both" => "both_audio_output",
                                    _ => "pc_audio_output",
                                };
                                if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                                    let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis() as u64)
                                        .unwrap_or(1);
                                    let m = cast::build_cast_audio_output_path(pc_id, peer_id, mode, now_ms);
                                    if let Ok(enc) = cipher.encrypt_frame(&m.encode()) {
                                        let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                        let _ = stream.write_all(&frame).await;
                                        info!("  <- TX Oplus_Cast audio output -> {mode}");
                                    }
                                }
                            }
                            "quality" => {
                                cast_webrtc::set_image_quality(arg);
                            }
                            "mtouch" => {
                                // Format: mtouch <action_u32> <w> <h> <cid> <id0>,<x0>,<y0> [id1,x1,y1 ...]
                                let toks: Vec<&str> = arg.split_whitespace().collect();
                                if toks.len() >= 5 {
                                    if let (Ok(action), Ok(w), Ok(h), Ok(cid)) = (
                                        toks[0].parse::<u32>(),
                                        toks[1].parse::<u16>(),
                                        toks[2].parse::<u16>(),
                                        toks[3].parse::<u32>(),
                                    ) {
                                        let mut ptrs = Vec::new();
                                        for pstr in &toks[4..] {
                                            let mut it = pstr.split(',');
                                            if let (Some(Ok(id)), Some(Ok(x)), Some(Ok(y))) = (
                                                it.next().map(|s| s.parse::<u32>()),
                                                it.next().map(|s| s.parse::<u32>()),
                                                it.next().map(|s| s.parse::<u32>()),
                                            ) {
                                                ptrs.push((id, x, y));
                                            }
                                        }
                                        if !ptrs.is_empty() {
                                            if let Some(srv) = cast_servers.get(&cid).or_else(|| cast_servers.values().next()) {
                                                let pkt = cast_webrtc::encode_multitouch_event(
                                                    action,
                                                    &ptrs,
                                                    w,
                                                    h,
                                                    srv.client_id as u32,
                                                );
                                                srv.send_reverse_control(pkt);
                                            }
                                        }
                                    }
                                }
                            }
                            "touch" => {
                                // Format: touch <down|up|move> <x> <y> [w] [h] [cid]
                                let toks: Vec<&str> = arg.split_whitespace().collect();
                                let cid = toks.get(5).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                                if let Some(usrv) = usb_casts.get(&cid).or_else(|| usb_casts.values().next()) {
                                    if toks.len() >= 3 {
                                        let action = match toks[0] {
                                            "down" | "0" => 0u32,
                                            "up" | "1" => 1u32,
                                            _ => 2u32,
                                        };
                                        let w = toks.get(3).and_then(|s| s.parse::<u16>().ok()).unwrap_or(1220);
                                        let h = toks.get(4).and_then(|s| s.parse::<u16>().ok()).unwrap_or(2712);
                                        if let (Ok(x), Ok(y)) = (toks[1].parse::<u32>(), toks[2].parse::<u32>()) {
                                            usrv.send_touch(action, x, y, w, h);
                                        }
                                    }
                                } else if let Some(srv) = cast_servers.get(&cid).or_else(|| cast_servers.values().next()) {
                                    if toks.len() >= 3 {
                                        let action = match toks[0] {
                                            "down" | "0" => 0u32,
                                            "up" | "1" => 1u32,
                                            _ => 2u32,
                                        };
                                        let w = toks.get(3).and_then(|s| s.parse::<u16>().ok()).unwrap_or(1220);
                                        let h = toks.get(4).and_then(|s| s.parse::<u16>().ok()).unwrap_or(2712);
                                        if let (Ok(x), Ok(y)) = (toks[1].parse::<u32>(), toks[2].parse::<u32>()) {
                                            let pkt = cast_webrtc::encode_touch_event(action, x, y, w, h, srv.client_id as u32);
                                            if action != 2 {
                                                info!("  <- TX ReverseControl touch cid={} action={action} ({x},{y})/{w}x{h} ({}B)", srv.client_id, pkt.len());
                                            }
                                            srv.send_reverse_control(pkt);
                                        }
                                    }
                                }
                            }
                            "wake" => {
                                let cid = arg.trim().parse::<u32>().unwrap_or(0);
                                if let Some(srv) = cast_servers.get(&cid).or_else(|| cast_servers.values().next()) {
                                    let scid = srv.client_id as u32;
                                    info!("  <- TX native ReverseControl wake (cid={scid}, kc=338+224)");
                                    for kc in [338u32, 224u32] {
                                        srv.send_reverse_control(cast_webrtc::encode_key_event(0, kc, 0, scid));
                                        srv.send_reverse_control(cast_webrtc::encode_key_event(1, kc, 0, scid));
                                    }
                                } else {
                                    info!("  wake requested (cid={cid}) with no active ODMF session yet");
                                }
                            }
                            "screen_off" => {
                                // Non-locking physical screen-off via ColorOS CastManagerService (`PCScreenOff`, cid=0 only).
                                if let Some(srv) = cast_servers.get(&0) {
                                    if !srv.is_video_ready() {
                                        warn!("  screen_off refused: main cast (cid=0) WebRTC session not ready yet");
                                    } else if cast_webrtc::is_phone_screen_off_or_locked() {
                                        warn!("  screen_off refused: phone is currently locked/off");
                                    } else {
                                        srv.schedule_cast_screen_off(0);
                                    }
                                } else {
                                    warn!("  screen_off refused: requires active main screen mirror cast (cid=0) so ColorOS CastManagerService intercepts power without locking");
                                }
                            }
                            "key" => {
                                // Format: key <keycode> [meta_state] [down|up] [cid]
                                let toks: Vec<&str> = arg.split_whitespace().collect();
                                let cid = toks.get(3).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                                if let (Some(usrv), Some(kc)) = (
                                    usb_casts.get(&cid).or_else(|| usb_casts.values().next()),
                                    toks.first().and_then(|s| s.parse::<u32>().ok()),
                                ) {
                                    let meta = toks.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                                    match toks.get(2).copied() {
                                        Some("down") => usrv.send_key(0, kc, meta),
                                        Some("up") => usrv.send_key(1, kc, meta),
                                        _ => {
                                            usrv.send_key(0, kc, meta);
                                            usrv.send_key(1, kc, meta);
                                        }
                                    }
                                } else if let (Some(srv), Some(kc)) = (
                                    cast_servers.get(&cid).or_else(|| cast_servers.values().next()),
                                    toks.first().and_then(|s| s.parse::<u32>().ok()),
                                ) {
                                    let meta = toks.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                                    let scid = srv.client_id as u32;
                                    match toks.get(2).copied() {
                                        Some("down") => {
                                            srv.send_reverse_control(cast_webrtc::encode_key_event(0, kc, meta, scid));
                                        }
                                        Some("up") => {
                                            srv.send_reverse_control(cast_webrtc::encode_key_event(1, kc, meta, scid));
                                        }
                                        _ => {
                                            info!("  <- TX ReverseControl keycode={kc} meta=0x{meta:x} cid={scid}");
                                            srv.send_reverse_control(cast_webrtc::encode_key_event(0, kc, meta, scid));
                                            srv.send_reverse_control(cast_webrtc::encode_key_event(1, kc, meta, scid));
                                        }
                                    }
                                }
                            }
                            "dbus_pub" => {
                                // Format: dbus_pub <topic_name> <json_payload>
                                let mut sp = arg.splitn(2, ' ');
                                if let (Some(topic), Some(payload)) = (sp.next(), sp.next()) {
                                    if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                                        let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                        let now_ms = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_millis() as u64)
                                            .unwrap_or(1);
                                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(payload.trim()) {
                                            let key = parsed.get("key").and_then(|v| v.as_str()).unwrap_or("");
                                            let val = parsed.get("value").cloned().unwrap_or(serde_json::Value::String(String::new()));
                                            if !key.is_empty() {
                                                let msg = databus::DataBusMsg::build_topic_data_json(
                                                    pc_id,
                                                    peer_id,
                                                    topic,
                                                    key,
                                                    val,
                                                    now_ms,
                                                );
                                                if let Ok(enc) = cipher.encrypt_frame(&msg.encode()) {
                                                    let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                                    let _ = stream.write_all(&frame).await;
                                                    info!("  <- TX DataBus `{topic}` key={key:?} ({}B)", frame.len());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "notifs" => {
                                let list = notif_mgr.list_active().await;
                                if list.is_empty() {
                                    info!("No active synced notifications.");
                                } else {
                                    info!("Active synced notifications ({}):", list.len());
                                    for n in list {
                                        let preview: String = n.body.lines().next().unwrap_or("").chars().take(80).collect();
                                        info!("  [id={}] {} | {}: {}", n.dbus_id, n.app_label, n.title, preview);
                                    }
                                }
                            }
                            "dismiss" => {
                                if arg.is_empty() || arg == "all" {
                                    notif_mgr.dismiss_cli(None).await;
                                } else if let Ok(id) = arg.parse::<u32>() {
                                    notif_mgr.dismiss_cli(Some(id)).await;
                                } else {
                                    warn!("Usage: dismiss <id|all>");
                                }
                            }
                            "reply" => {
                                let mut rp = arg.splitn(2, ' ');
                                if let (Some(id_s), Some(text)) = (rp.next(), rp.next()) {
                                    if let Ok(id) = id_s.parse::<u32>() {
                                        notif_mgr.reply_cli(id, text.trim()).await;
                                    } else {
                                        warn!("Usage: reply <id> <message>");
                                    }
                                } else {
                                    warn!("Usage: reply <id> <message>");
                                }
                            }
                            "root" | "ls" | "recent" => {
                                if let (Some(sid), Some(ref mut cipher)) = (oshare_router.ctrl_sid, app_cipher.as_mut()) {
                                    cmd_seq += 1;
                                    let session_id = format!("oplus-linux-{cmd_seq}");
                                    let req_json = match verb {
                                        "root" => oshare_router.build_file_root_req(&session_id),
                                        "recent" => oshare_router.build_file_recent_req(&session_id),
                                        _ => {
                                            let path = if arg.is_empty() { "/storage/emulated/0" } else { arg };
                                            oshare_router.build_file_path_list_req(path, 1, 50, &session_id)
                                        }
                                    };
                                    if let Ok(enc) = cipher.encrypt_frame_compact(&req_json) {
                                        let frame = oaf::frame_tl_data(sid, &enc);
                                        info!("  <- TX OShare CLI `{line}` on sid={sid} ({}B)", frame.len());
                                        let _ = stream.write_all(&frame).await;
                                    }
                                } else {
                                    warn!("OShare not ready yet (wait for '*** OSHARE READY! ***')");
                                }
                            }
                            "oshare_raw" => {
                                if !arg.is_empty() {
                                    if let (Some(sid), Some(ref mut cipher)) = (oshare_router.ctrl_sid, app_cipher.as_mut()) {
                                        if let Ok(enc) = cipher.encrypt_frame_compact(arg.as_bytes()) {
                                            let frame = oaf::frame_tl_data(sid, &enc);
                                            info!("  <- TX OShare RAW from Electron on sid={sid} ({}B)", frame.len());
                                            let _ = stream.write_all(&frame).await;
                                        }
                                    } else {
                                        if pending_oshare_raw.len() < 32 {
                                            pending_oshare_raw.push(arg.to_string());
                                        }
                                        info!("  Queued oshare_raw until OShare is ready (queued={})", pending_oshare_raw.len());
                                    }
                                }
                            }
                            "get" => {
                                if arg.is_empty() {
                                    warn!("Usage: get <phone_path> [phone_path2 ...]  (e.g. get /storage/emulated/0/Download/file.jpg)");
                                } else if let (Some(sid), Some(ref mut cipher)) = (oshare_router.ctrl_sid, app_cipher.as_mut()) {
                                    let paths = split_cli_paths(arg);
                                    let ws_msg = oshare::OShareRouter::build_download_request_ws_msg(&paths, &friendly_name);
                                    if let Some(ref tx) = oshare_router.ws_client_tx {
                                        info!("  <- Queuing `get` ({} file(s)) on active OShare WS: {:?}", paths.len(), paths);
                                        let _ = tx.send(ws_msg);
                                    } else {
                                        cmd_seq += 1;
                                        oshare_router.pending_downloads.push(ws_msg);
                                        let req_json = oshare_router.build_ws_clientstart_req(&format!("oplus-linux-get-{cmd_seq}"));
                                        if let Ok(enc) = cipher.encrypt_frame_compact(&req_json) {
                                            let frame = oaf::frame_tl_data(sid, &enc);
                                            info!("  <- TX OShare clientstart for `get {:?}` on sid={sid} ({}B)", paths, frame.len());
                                            let _ = stream.write_all(&frame).await;
                                        }
                                    }
                                } else {
                                    warn!("OShare not ready yet (wait for '*** OSHARE READY! ***')");
                                }
                            }
                            "put" => {
                                if arg.is_empty() {
                                    warn!("Usage: put <local_file_path> [more_paths...]  (e.g. put ~/Downloads/a.png ~/Downloads/b.pdf)");
                                } else if let (Some(sid), Some(ref mut cipher), Some(init_info)) = (
                                    oshare_router.ctrl_sid,
                                    app_cipher.as_mut(),
                                    oshare_router.init_info.clone(),
                                ) {
                                    let raw_paths = split_cli_paths(arg);
                                    let expanded_paths: Vec<std::path::PathBuf> = raw_paths
                                        .into_iter()
                                        .map(|p| {
                                            if let Some(rest) = p.strip_prefix("~/") {
                                                if let Ok(home) = std::env::var("HOME") {
                                                    return std::path::PathBuf::from(home).join(rest);
                                                }
                                            }
                                            std::path::PathBuf::from(p)
                                        })
                                        .collect();
                                    if oshare_router.upload_server.is_none() {
                                        match oshare_transfer::OShareUploadServer::start(&init_info).await {
                                            Ok(srv) => oshare_router.upload_server = Some(srv),
                                            Err(e) => {
                                                warn!("Failed to start OShare Upload Server: {e}");
                                                continue;
                                            }
                                        }
                                    }
                                    if let Some(ref srv) = oshare_router.upload_server {
                                        match srv.queue_files(expanded_paths, &friendly_name).await {
                                            Ok(task) => {
                                                let local_ip = stream
                                                    .local_addr()
                                                    .map(|a| a.ip().to_string())
                                                    .unwrap_or_else(|_| "192.168.1.138".to_string());
                                                maybe_adb_reverse_usb_port(&local_ip, srv.port).await;
                                                cmd_seq += 1;
                                                let req_json = oshare_router.build_ws_serverstart_req(
                                                    &local_ip,
                                                    srv.port,
                                                    &format!("oplus-linux-put-{cmd_seq}"),
                                                );
                                                if let Ok(enc) = cipher.encrypt_frame_compact(&req_json) {
                                                    let frame = oaf::frame_tl_data(sid, &enc);
                                                    info!(
                                                        "  <- TX OShare serverstart ({local_ip}:{}) for `put {}` ({} file(s), {}B) on sid={sid}",
                                                        srv.port,
                                                        task.summary_name(),
                                                        task.files.len(),
                                                        task.total_size()
                                                    );
                                                    let _ = stream.write_all(&frame).await;
                                                }
                                            }
                                            Err(e) => warn!("`put` failed: {e}"),
                                        }
                                    }
                                } else {
                                    warn!("OShare not ready yet (wait for '*** OSHARE READY! ***')");
                                }
                            }
                            _ => {
                                info!("Unknown command {:?}. Type `help` for commands.", verb);
                            }
                        }
                    }
                    Some(out_notif) = notif_out_rx.recv() => {
                        if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(1);
                            let dbs_msg = databus::DataBusMsg::build_topic_data_json(
                                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                                peer_id,
                                out_notif.topic,
                                out_notif.key,
                                out_notif.value,
                                now_ms,
                            );
                            if let Ok(enc) = cipher.encrypt_frame(&dbs_msg.encode()) {
                                let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                info!("  <- TX {} ({}B)", out_notif.label, frame.len());
                                let _ = stream.write_all(&frame).await;
                            }
                        }
                    }
                    Some(new_clip) = clip_rx.recv() => {
                        if let (Some(ref mut cipher), Some(peer_id)) = (app_cipher.as_mut(), peer_dev_id) {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(1);
                            let (clip_msg, summary) = match new_clip {
                                clipboard::ClipboardItem::Text(text) => {
                                    let preview: String = text.chars().take(60).collect();
                                    (
                                        databus::DataBusMsg::build_clipboard_text(
                                            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                                            peer_id,
                                            &text,
                                            now_ms,
                                        ),
                                        format!("text ({} chars): {:?}", text.len(), preview),
                                    )
                                }
                                clipboard::ClipboardItem::Image { png_bytes, width, height } => (
                                    databus::DataBusMsg::build_clipboard_image(
                                        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                                        peer_id,
                                        &png_bytes,
                                        width,
                                        height,
                                        now_ms,
                                    ),
                                    format!("image ({}B, {}x{})", png_bytes.len(), width, height),
                                ),
                            };
                            if let Ok(enc) = cipher.encrypt_frame(&clip_msg.encode()) {
                                let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                info!("Clipboard -> Phone {summary}");
                                let _ = stream.write_all(&frame).await;
                            }
                        }
                    }
                    read_res = stream.read(&mut tmp) => match read_res {
                    Ok(0) => {
                        info!("DataTrans :{port} peer {peer} closed connection");
                        break;
                    }
                    Ok(n) => {
                        rx_buf.extend_from_slice(&tmp[..n]);
                        while rx_buf.len() >= 2 {
                            let frame_len = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
                            if rx_buf.len() < 2 + frame_len {
                                break;
                            }
                            let payload: Vec<u8> = rx_buf.drain(..2 + frame_len).skip(2).collect();

                            match state {
                                OafConnState::PreAuth => {
                                    if payload.first() == Some(&0x02) {
                                        let peer_id = if payload.len() >= 39 {
                                            String::from_utf8_lossy(&payload[3..39]).into_owned()
                                        } else {
                                            String::new()
                                        };
                                        info!(
                                            "  -> OAF EPI_ANSWER ({}B): peer_id={:?}",
                                            payload.len(),
                                            peer_id
                                        );
                                    } else if let Ok(req) = oaf::KscAuthRequest::parse(&payload) {
                                        let dev_id_hex = hex::encode(req.device_id).to_uppercase();
                                        oshare_router.peer_device_id = dev_id_hex.clone();
                                        info!(
                                            "  -> KSC AuthRequest: qc={} tc={} dev_id={} ksc_alias={}",
                                            hex::encode(req.qc),
                                            req.tc,
                                            dev_id_hex,
                                            hex::encode(req.ksc_alias)
                                        );
                                        let ksc_opt = match ksc_store.read().await.clone() {
                                            Some(k) => Some(k),
                                            None => dev_store
                                                .read()
                                                .await
                                                .find_ksc_by_device_id(&dev_id_hex),
                                        };
                                        if let Some(ksc) = ksc_opt {
                                            let (resp, qs, ts, rs) =
                                                oaf::build_ksc_auth_response(&req, &ksc);
                                            peer_dev_id = Some(req.device_id);
                                            app_cipher = Some(databus::AppCipher::new(
                                                ksc.clone(),
                                                req.qc,
                                                qs,
                                            ));
                                            info!(
                                                "  <- TX KSC AuthResponse ({}B): qs={} ts={} Rs={}",
                                                resp.len(),
                                                hex::encode(qs),
                                                ts,
                                                hex::encode(rs)
                                            );
                                            let _ = stream.write_all(&resp).await;
                                        } else {
                                            warn!("  No KSC found for {dev_id_hex}; cannot reply to AuthRequest");
                                        }
                                    } else if let Ok(cfm) = oaf::KscAuthConfirm::parse(&payload) {
                                        info!(
                                            "  -> *** KSC AuthConfirm *** status={} Rc_2={} -> OAF CONNECTED!",
                                            cfm.status,
                                            hex::encode(cfm.rc2)
                                        );
                                        if cfm.status == 0 {
                                            state = OafConnState::Connected;
                                            // Match OPPO's own "delay 50ms to send capex sync query" — wait 150ms
                                            // so the phone finishes reconfigureConnection (AuthHandler -> TransportManager)
                                            // and registers reserved sessionId=1 before our Capex Query arrives.
                                            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                                            let capex_query = oaf::capex::build_sync_query(&[
                                                "Oplus_HeySynergy_PCConnect_Relay",
                                                "app:oshare.mac.agent",
                                                "oshare.agent",
                                            ]);
                                            let frame = oaf::frame_tl_data(
                                                oaf::session_id::CAPEX,
                                                &capex_query,
                                            );
                                            info!(
                                                "  <- TX Capex Sync Query on session=2 ({}B): {}",
                                                frame.len(),
                                                hex::encode(&frame)
                                            );
                                            let _ = stream.write_all(&frame).await;
                                        }
                                    } else {
                                        info!(
                                            "DataTrans :{port} PreAuth RX ({}B): hex={}",
                                            payload.len(),
                                            hex::encode(&payload)
                                        );
                                    }
                                }
                                OafConnState::Connected => {
                                    match oaf::TlHeader::decode(&payload, false) {
                                        Ok((hdr, hdr_len)) => {
                                            let body = &payload[hdr_len..];
                                            info!(
                                                "OAF TL RX: type={} sid={} frag={:?} body={}B",
                                                hdr.frame_type,
                                                hdr.session_id,
                                                hdr.frag_mode,
                                                body.len()
                                            );
                                            if let Some(full_msg) = reassembler.push(hdr, body) {
                                                match hdr.session_id {
                                                    oaf::session_id::CAPEX => {
                                                        match oaf::capex::parse(&full_msg) {
                                                            Ok(oaf::capex::CapexMsg::Response {
                                                                query_type,
                                                                checksum,
                                                                apps,
                                                            }) => {
                                                                let total_profiles: usize = apps
                                                                    .iter()
                                                                    .map(|a| a.profiles.len())
                                                                    .sum();
                                                                info!(
                                                                    "  -> *** Capex Response *** query_type={} checksum={:?} apps={} profiles={}",
                                                                    query_type,
                                                                    checksum,
                                                                    apps.len(),
                                                                    total_profiles
                                                                );
                                                                for app in &apps {
                                                                    info!(
                                                                        "     App: {} ({}) -> {} profiles",
                                                                        app.app_id,
                                                                        app.app_name,
                                                                        app.profiles.len()
                                                                    );
                                                                    for p in &app.profiles {
                                                                        info!(
                                                                            "       - profile={:?} agent_id={} role={} ver={}",
                                                                            p.profile_id, p.agent_id, p.role, p.version
                                                                        );
                                                                        if p.profile_id == "app:oshare.mac.agent" && p.role == 4 {
                                                                            oshare_provider_agent_id = Some(p.agent_id);
                                                                        }
                                                                    }
                                                                }
                                                                let cfm = oaf::capex::build_confirm(0, 0);
                                                                let frame = oaf::frame_tl_data(
                                                                    oaf::session_id::CAPEX,
                                                                    &cfm,
                                                                );
                                                                info!("  <- TX Capex Confirm ({}B)", frame.len());
                                                                let _ = stream.write_all(&frame).await;
                                                            }
                                                            Ok(oaf::capex::CapexMsg::Query {
                                                                query_type,
                                                                checksum,
                                                                profile_ids,
                                                            }) => {
                                                                info!(
                                                                    "  -> Capex Query: query_type={} checksum={:?} requested={:?}",
                                                                    query_type, checksum, profile_ids
                                                                );
                                                                let pc_apps = vec![oaf::capex::AppServices {
                                                                    app_id: "com.oplus.devicespace".to_string(),
                                                                    app_name: "O+Connect".to_string(),
                                                                    profiles: vec![
                                                                        oaf::capex::ServiceProfile {
                                                                            agent_id: 1,
                                                                            profile_id: "Oplus_HeySynergy_PCConnect_Relay".to_string(),
                                                                            version: 1,
                                                                            role: 1,
                                                                            timeout: 10,
                                                                        },
                                                                        oaf::capex::ServiceProfile {
                                                                            agent_id: 2,
                                                                            profile_id: "app:oshare.mac.agent".to_string(),
                                                                            version: 256,
                                                                            role: 5, // CONSUMER (matches phone MacProviderAgent role=4)
                                                                            timeout: 10,
                                                                        },
                                                                        oaf::capex::ServiceProfile {
                                                                            agent_id: 3,
                                                                            profile_id: "app:oshare.mac.agent".to_string(),
                                                                            version: 256,
                                                                            role: 4, // PROVIDER (matches phone MacConsumerAgent role=5)
                                                                            timeout: 10,
                                                                        },
                                                                    ],
                                                                }];
                                                                let rsp = oaf::capex::build_response(
                                                                    query_type,
                                                                    0,
                                                                    &pc_apps,
                                                                );
                                                                let frame = oaf::frame_tl_data(
                                                                    oaf::session_id::CAPEX,
                                                                    &rsp,
                                                                );
                                                                info!(
                                                                    "  <- TX Capex Response ({}B)",
                                                                    frame.len()
                                                                );
                                                                let _ = stream.write_all(&frame).await;
                                                            }
                                                            Ok(oaf::capex::CapexMsg::Confirm {
                                                                confirm_id,
                                                                status,
                                                            }) => {
                                                                info!(
                                                                    "  -> *** CAPEX INITIAL SYNC COMPLETE — OAF CONNECTED! *** confirm_id={} status={}",
                                                                    confirm_id, status
                                                                );
                                                                if let Some(peer_agent) = oshare_provider_agent_id.take() {
                                                                    let sids = [10u16, 11u16];
                                                                    let cids = [104u16, 110u16];
                                                                    oshare_router.register_service("app:oshare.mac.agent", &sids, &cids);
                                                                    let req = oaf::session_mgmt::build_create_service_request(
                                                                        2,
                                                                        peer_agent,
                                                                        "app:oshare.mac.agent",
                                                                        &sids,
                                                                        &cids,
                                                                    );
                                                                    let frame = oaf::frame_tl_data(oaf::session_id::SESSION_MGMT, &req);
                                                                    info!("  <- TX OShare CreateServiceRequest (peer_agent={peer_agent}, {}B)", frame.len());
                                                                    let _ = stream.write_all(&frame).await;
                                                                }
                                                            }
                                                            Ok(oaf::capex::CapexMsg::Unknown {
                                                                msg_type,
                                                                raw,
                                                            }) => {
                                                                info!(
                                                                    "  -> Capex Unknown type={} ({}B): {}",
                                                                    msg_type,
                                                                    raw.len(),
                                                                    hex::encode(&raw)
                                                                );
                                                            }
                                                            Err(e) => {
                                                                warn!(
                                                                    "  Capex parse error: {e} raw={}",
                                                                    hex::encode(&full_msg)
                                                                );
                                                            }
                                                        }
                                                    }
                                                    oaf::session_id::SESSION_MGMT => {
                                                        if let Ok(req) = oaf::session_mgmt::CreateServiceRequest::parse(&full_msg) {
                                                            info!(
                                                                "  -> SessionMgmt CreateServiceRequest: profile={:?} peer_agent={} local_agent={} sessions={:?} channels={:?}",
                                                                req.profile_id,
                                                                req.peer_agent_id,
                                                                req.local_agent_id,
                                                                req.session_ids,
                                                                req.channel_ids
                                                            );
                                                            let reply = oaf::session_mgmt::build_create_service_reply(
                                                                req.local_agent_id,
                                                                req.peer_agent_id,
                                                                &req.profile_id,
                                                                0,
                                                                &req.session_ids,
                                                            );
                                                            oshare_router.register_service(
                                                                &req.profile_id,
                                                                &req.session_ids,
                                                                &req.channel_ids,
                                                            );
                                                            let frame = oaf::frame_tl_data(
                                                                oaf::session_id::SESSION_MGMT,
                                                                &reply,
                                                            );
                                                            info!("  <- TX SessionMgmt CreateServiceReply ({}B)", frame.len());
                                                            let _ = stream.write_all(&frame).await;
                                                        } else if let Ok(auth_req) = oaf::session_mgmt::AgentAuthRequest::parse(&full_msg) {
                                                            info!(
                                                                "  -> SessionMgmt AgentAuthRequest: profile={:?} remote_agent={} local_agent={}",
                                                                auth_req.profile_id, auth_req.remote_agent_id, auth_req.local_agent_id
                                                            );
                                                            let resp = oaf::session_mgmt::build_agent_auth_response(&auth_req, &[]);
                                                            let frame = oaf::frame_tl_data(oaf::session_id::SESSION_MGMT, &resp);
                                                            info!("  <- TX SessionMgmt AgentAuthResponse ({}B)", frame.len());
                                                            let _ = stream.write_all(&frame).await;
                                                        } else if let Ok(reply) = oaf::session_mgmt::CreateServiceReply::parse(&full_msg) {
                                                            if reply.status == 0 {
                                                                info!(
                                                                    "  -> *** OSHARE SERVICE ACCEPTED! *** profile={:?} remote_agent={} local_agent={} sessions={:?}",
                                                                    reply.profile_id, reply.remote_agent_id, reply.local_agent_id, reply.session_ids
                                                                );
                                                            } else {
                                                                warn!(
                                                                    "  -> SessionMgmt CreateServiceReply REJECTED: status={} profile={:?} remote_agent={} local_agent={} sessions={:?}",
                                                                    reply.status, reply.profile_id, reply.remote_agent_id, reply.local_agent_id, reply.session_ids
                                                                );
                                                            }
                                                        } else {
                                                            info!(
                                                                "  -> SessionMgmt RX ({}B): hex={}",
                                                                full_msg.len(),
                                                                hex::encode(&full_msg[..full_msg.len().min(128)])
                                                            );
                                                        }
                                                    }
                                                    oaf::session_id::DATABUS_8 => {
                                                        if let Some(ref mut cipher) = app_cipher {
                                                            match cipher.decrypt_frame(&full_msg) {
                                                                Ok((t, pt)) => {
                                                                    match databus::DataBusMsg::parse(&pt) {
                                                                        Ok(msg) => {
                                                                            info!(
                                                                                "  -> *** DataBus RX (t={t}, type={}, src={}, dest={}) *** payload={}",
                                                                                msg.msg_type,
                                                                                hex::encode(msg.local_src).to_uppercase(),
                                                                                hex::encode(msg.local_des).to_uppercase(),
                                                                                msg.payload_text()
                                                                            );
                                                                            if let Some(tx) = DATABUS_RX_TX.get() {
                                                                                let payload_str = msg.payload_text();
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&payload_str) {
                                                                                    let topic = v
                                                                                        .get("dbs_msg_topic")
                                                                                        .and_then(|t| t.get("dbs_topic_name"))
                                                                                        .and_then(|s| s.as_str())
                                                                                        .unwrap_or("");
                                                                                    let inner = v
                                                                                        .get("dbs_msg_payload")
                                                                                        .and_then(|s| s.as_str())
                                                                                        .unwrap_or("");
                                                                                    if !topic.is_empty() && !inner.is_empty() {
                                                                                        let ev = serde_json::json!({
                                                                                            "topic_name": topic,
                                                                                            "topic_message": inner,
                                                                                        })
                                                                                        .to_string();
                                                                                        if inner.contains("all_recent_app")
                                                                                            || inner.contains("batteryInfo")
                                                                                            || inner.contains("switchStatus")
                                                                                            || inner.contains("http_msg")
                                                                                        {
                                                                                            if let Some(cache) = DATABUS_REPLAY_CACHE.get() {
                                                                                                if let Ok(mut guard) = cache.lock() {
                                                                                                    if guard.len() > 24 {
                                                                                                        guard.remove(0);
                                                                                                    }
                                                                                                    guard.push(ev.clone());
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                        let _ = tx.send(ev);
                                                                                    } else if v.get("data_sync_msg_module").and_then(|m| m.as_i64()) == Some(15001) {
                                                                                        if let Some(ds_str) = v.get("data_sync_msg_payload").and_then(|s| s.as_str()) {
                                                                                            if let Ok(ds_val) = serde_json::from_str::<serde_json::Value>(ds_str) {
                                                                                                let screen_on = ds_val.get("device_screen_status").and_then(|x| x.as_bool());
                                                                                                let locked = ds_val.get("device_screen_locked_status").and_then(|x| x.as_bool());
                                                                                                if screen_on.is_some() || locked.is_some() {
                                                                                                    let st = if screen_on == Some(false) {
                                                                                                        "off"
                                                                                                    } else if locked == Some(true) {
                                                                                                        "locked"
                                                                                                    } else {
                                                                                                        "unlocked"
                                                                                                    };
                                                                                                    cast_webrtc::set_phone_lock_state(st);
                                                                                                    info!("  Phone screen/lock state (DataSync 15001) -> {st}");
                                                                                                    if let Some(srv) = cast_servers.get(&0) {
                                                                                                        if locked == Some(true) {
                                                                                                            pending_unlock_screen_off = true;
                                                                                                            srv.trigger_unlock_prompt();
                                                                                                        } else if st == "unlocked" {
                                                                                                            srv.reset_unlock_prompt();
                                                                                                            if pending_unlock_screen_off {
                                                                                                                pending_unlock_screen_off = false;
                                                                                                                info!("  Phone unlocked during cast (DataSync 15001) — scheduling ColorOS CastScreenOff");
                                                                                                                srv.schedule_cast_screen_off(1200);
                                                                                                            }
                                                                                                        }
                                                                                                    }
                                                                                                }
                                                                                                if let Some(bat) = ds_val.get("batteryInfo") {
                                                                                                    let level = bat.get("batteryLevel").and_then(|x| x.as_i64()).unwrap_or(0);
                                                                                                    let charging = bat.get("batteryCharging").and_then(|x| x.as_i64()).unwrap_or(0);
                                                                                                    let val_str = serde_json::json!({
                                                                                                        "type_from": 100,
                                                                                                        "batteryLevel": level,
                                                                                                        "batteryCharging": charging,
                                                                                                    }).to_string();
                                                                                                    let inner_bat = serde_json::json!({
                                                                                                        "key": "batteryInfo",
                                                                                                        "value": val_str,
                                                                                                    }).to_string();
                                                                                                    let ev = serde_json::json!({
                                                                                                        "topic_name": "Oplus_MacConnect",
                                                                                                        "topic_message": inner_bat,
                                                                                                    }).to_string();
                                                                                                    if let Some(cache) = DATABUS_REPLAY_CACHE.get() {
                                                                                                        if let Ok(mut guard) = cache.lock() {
                                                                                                            if guard.len() > 24 {
                                                                                                                guard.remove(0);
                                                                                                            }
                                                                                                            guard.push(ev.clone());
                                                                                                        }
                                                                                                    }
                                                                                                    let _ = tx.send(ev);
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                            if msg.msg_type == databus::DataBusMsg::MSG_TYPE_HELLO {
                                                                                let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                                                let now_ms = std::time::SystemTime::now()
                                                                                    .duration_since(std::time::UNIX_EPOCH)
                                                                                    .map(|d| d.as_millis() as u64)
                                                                                    .unwrap_or(1);
                                                                                let hello = databus::DataBusMsg::build_hello(
                                                                                    pc_id,
                                                                                    msg.local_src,
                                                                                    &friendly_name,
                                                                                    now_ms,
                                                                                );
                                                                                if let Ok(enc) = cipher.encrypt_frame(&hello.encode()) {
                                                                                    let frame = oaf::frame_tl_data(
                                                                                        oaf::session_id::DATABUS_8,
                                                                                        &enc,
                                                                                    );
                                                                                    info!("  <- TX Encrypted DataBus Hello ({}B)", frame.len());
                                                                                    let _ = stream.write_all(&frame).await;
                                                                                }
                                                                                let sync = databus::DataBusMsg::build_topic_sync(
                                                                                    pc_id,
                                                                                    msg.local_src,
                                                                                    &[
                                                                                        "Oplus_MacConnect",
                                                                                        "Oplus_PcConnect",
                                                                                        "Oplus_Cast",
                                                                                        "Oplus_HeySynergy_PCConnect_Relay",
                                                                                        "Oplus_HeySynergy_ApplicationRelay_00",
                                                                                        "MaterialFlowTopic",
                                                                                        "Oplus_Wifi_NetShare",
                                                                                        "DEVICEMGR_TOPIC",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification_Publisher",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber",
                                                                                    ],
                                                                                    now_ms + 1,
                                                                                );
                                                                                if let Ok(enc) = cipher.encrypt_frame(&sync.encode()) {
                                                                                    let frame = oaf::frame_tl_data(
                                                                                        oaf::session_id::DATABUS_8,
                                                                                        &enc,
                                                                                    );
                                                                                    info!("  <- TX Encrypted DataBus TopicSync (type=82, {}B)", frame.len());
                                                                                    let _ = stream.write_all(&frame).await;
                                                                                }
                                                                            } else if msg.msg_type == databus::DataBusMsg::MSG_TYPE_DBS_BROADCAST
                                                                                && msg.payload_text().contains("\"msg_topic_sync\"")
                                                                            {
                                                                                // Phone created a new publisher (e.g. ClipBoardDataBusScene on Oplus_MacConnect)
                                                                                // and is re-syncing subscribers. Reply immediately so it drains mPublishMacQueue!
                                                                                let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                                                let now_ms = std::time::SystemTime::now()
                                                                                    .duration_since(std::time::UNIX_EPOCH)
                                                                                    .map(|d| d.as_millis() as u64)
                                                                                    .unwrap_or(10);
                                                                                let sync = databus::DataBusMsg::build_topic_sync(
                                                                                    pc_id,
                                                                                    msg.local_src,
                                                                                    &[
                                                                                        "Oplus_MacConnect",
                                                                                        "Oplus_PcConnect",
                                                                                        "Oplus_Cast",
                                                                                        "Oplus_HeySynergy_PCConnect_Relay",
                                                                                        "Oplus_HeySynergy_ApplicationRelay_00",
                                                                                        "MaterialFlowTopic",
                                                                                        "Oplus_Wifi_NetShare",
                                                                                        "DEVICEMGR_TOPIC",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification_Publisher",
                                                                                        "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber",
                                                                                    ],
                                                                                    now_ms,
                                                                                );
                                                                                if let Ok(enc) = cipher.encrypt_frame(&sync.encode()) {
                                                                                    let frame = oaf::frame_tl_data(
                                                                                        oaf::session_id::DATABUS_8,
                                                                                        &enc,
                                                                                    );
                                                                                    info!("  <- TX Encrypted DataBus TopicSync reply to broadcast (type=82, {}B)", frame.len());
                                                                                    let _ = stream.write_all(&frame).await;
                                                                                }
                                                                            } else if msg.msg_type == databus::DataBusMsg::MSG_TYPE_DBS
                                                                                && msg.payload_text().contains("\"msg_topic_sync\"")
                                                                                && !clip_watcher_started
                                                                            {
                                                                                let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                                                let now_ms = std::time::SystemTime::now()
                                                                                    .duration_since(std::time::UNIX_EPOCH)
                                                                                    .map(|d| d.as_millis() as u64)
                                                                                    .unwrap_or(10);
                                                                                for (label, m) in [
                                                                                    (
                                                                                        "MacClientVersion",
                                                                                        databus::DataBusMsg::build_mac_topic_data(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            "MacClientVersion",
                                                                                            "17.100.15",
                                                                                            now_ms,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "pcAbility",
                                                                                        databus::DataBusMsg::build_pc_ability(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            now_ms + 1,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "pcSsid",
                                                                                        databus::DataBusMsg::build_pc_ssid(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            &std::process::Command::new("nmcli")
                                                                                                .args(["-t", "-f", "active,ssid", "dev", "wifi"])
                                                                                                .output()
                                                                                                .ok()
                                                                                                .and_then(|o| {
                                                                                                    String::from_utf8_lossy(&o.stdout)
                                                                                                        .lines()
                                                                                                        .find_map(|l| l.strip_prefix("yes:").map(String::from))
                                                                                                })
                                                                                                .unwrap_or_default(),
                                                                                            now_ms + 2,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "clipboard_state_first_time",
                                                                                        databus::DataBusMsg::build_clipboard_state_first_time(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            now_ms + 3,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "Notification_Add_Sub",
                                                                                        databus::DataBusMsg::build_topic_data(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber",
                                                                                            "HeySynergy_Notification_Add",
                                                                                            "",
                                                                                            now_ms + 3,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "Notification_Delete_Sub",
                                                                                        databus::DataBusMsg::build_topic_data(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber",
                                                                                            "HeySynergy_Notification_Delete",
                                                                                            "",
                                                                                            now_ms + 4,
                                                                                        ),
                                                                                    ),
                                                                                    (
                                                                                        "Notification_Error_Sub",
                                                                                        databus::DataBusMsg::build_topic_data(
                                                                                            pc_id,
                                                                                            msg.local_src,
                                                                                            "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber",
                                                                                            "HeySynergy_Notification_Error",
                                                                                            "",
                                                                                            now_ms + 5,
                                                                                        ),
                                                                                    ),
                                                                                ] {
                                                                                    if let Ok(enc) = cipher.encrypt_frame(&m.encode()) {
                                                                                        let frame = oaf::frame_tl_data(
                                                                                            oaf::session_id::DATABUS_8,
                                                                                            &enc,
                                                                                        );
                                                                                        info!("  <- TX Encrypted {label} ({}B)", frame.len());
                                                                                        let _ = stream.write_all(&frame).await;
                                                                                    }
                                                                                }
                                                                                clip_watcher_started = true;
                                                                                clip_bridge.spawn_watcher(clip_tx.clone());
                                                                                info!("  Wayland clipboard watcher started (bidirectional sync active)");
                                                                            } else if msg.payload_text().contains("vdc_phone_init") {
                                                                                let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                                                let now_ms = std::time::SystemTime::now()
                                                                                    .duration_since(std::time::UNIX_EPOCH)
                                                                                    .map(|d| d.as_millis() as u64)
                                                                                    .unwrap_or(1);
                                                                                let audio_path = cast_webrtc::current_audio_output_path();
                                                                                let m = cast::build_cast_audio_output_path(
                                                                                    pc_id,
                                                                                    msg.local_src,
                                                                                    audio_path,
                                                                                    now_ms,
                                                                                );
                                                                                if let Ok(enc) = cipher.encrypt_frame(&m.encode()) {
                                                                                    let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                                                                    let _ = stream.write_all(&frame).await;
                                                                                    info!("  <- TX Oplus_Cast `{audio_path}` in reply to `vdc_phone_init` ({}B)", frame.len());
                                                                                }
                                                                            } else if msg.payload_text().contains("accept_pc_control") {
                                                                                let pc_id = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
                                                                                let now_ms = std::time::SystemTime::now()
                                                                                    .duration_since(std::time::UNIX_EPOCH)
                                                                                    .map(|d| d.as_millis() as u64)
                                                                                    .unwrap_or(1);
                                                                                let m = cast::build_cast_accept_pc_control(
                                                                                    pc_id,
                                                                                    msg.local_src,
                                                                                    0,
                                                                                    now_ms,
                                                                                );
                                                                                if let Ok(enc) = cipher.encrypt_frame(&m.encode()) {
                                                                                    let frame = oaf::frame_tl_data(oaf::session_id::DATABUS_8, &enc);
                                                                                    let _ = stream.write_all(&frame).await;
                                                                                    info!("  <- TX Oplus_Cast `accept_pc_control` ack ({}B)", frame.len());
                                                                                }
                                                                            } else if msg.payload_text().contains("close_all_window") {
                                                                                let drained: Vec<_> = cast_servers.drain().map(|(_, v)| v).collect();
                                                                                pending_unlock_screen_off = false;
                                                                                info!("  -> Phone ended all casts (close_all_window) — stopping {} Odmf server(s)", drained.len());
                                                                                for srv in drained {
                                                                                    srv.stop();
                                                                                }
                                                                            } else if msg.payload_text().contains("cast_disconnect")
                                                                                || msg.payload_text().contains("stop_mirage_cast")
                                                                            {
                                                                                let pt_txt = msg.payload_text();
                                                                                let mut stop_cid = 0u32;
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&pt_txt) {
                                                                                    if let Some(p_str) = v.get("dbs_msg_payload").and_then(|x| x.as_str()) {
                                                                                        if let Ok(p) = serde_json::from_str::<serde_json::Value>(p_str) {
                                                                                            if let Some(val_str) = p.get("value").and_then(|x| x.as_str()) {
                                                                                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(val_str) {
                                                                                                    if let Some(c) = val.get("client_id").and_then(|x| x.as_u64()) {
                                                                                                        stop_cid = c as u32;
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                                if let Some(srv) = cast_servers.remove(&stop_cid) {
                                                                                    if stop_cid == 0 {
                                                                                        pending_unlock_screen_off = false;
                                                                                    }
                                                                                    info!("  -> Phone ended cast (cast_disconnect, cid={stop_cid}) — stopping Odmf server & closing video socket");
                                                                                    srv.stop();
                                                                                }
                                                                            } else if msg.payload_text().contains("SyncLockStatus") {
                                                                                let text = msg.payload_text();
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                                                                                    if let Some(p_str) = v.get("dbs_msg_payload").and_then(|x| x.as_str()) {
                                                                                        if let Ok(p) = serde_json::from_str::<serde_json::Value>(p_str) {
                                                                                            if let Some(val_str) = p.get("value").and_then(|x| x.as_str()) {
                                                                                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(val_str) {
                                                                                                    if let Some(lc) = val.get("Lock_Cover").and_then(|x| x.as_str()) {
                                                                                                        let st = if lc == "1" { "lock_cover" } else { "unlocked" };
                                                                                                        cast_webrtc::set_phone_lock_state(st);
                                                                                                        info!("  Phone SyncLockStatus -> {st} (Lock_Cover={lc})");
                                                                                                        if let Some(srv) = cast_servers.get(&0) {
                                                                                                            if lc == "1" {
                                                                                                                pending_unlock_screen_off = true;
                                                                                                                srv.trigger_unlock_prompt();
                                                                                                            } else {
                                                                                                                srv.reset_unlock_prompt();
                                                                                                                if pending_unlock_screen_off {
                                                                                                                    pending_unlock_screen_off = false;
                                                                                                                    info!("  Phone unlocked during cast (SyncLockStatus Lock_Cover=0) — scheduling ColorOS CastScreenOff");
                                                                                                                    srv.schedule_cast_screen_off(1200);
                                                                                                                }
                                                                                                            }
                                                                                                        }
                                                                                                    } else if let Some(ls) = val.get("Lock_Status").and_then(|x| x.as_str()) {
                                                                                                        let st = if ls == "1" { "locked" } else { "unlocked" };
                                                                                                        cast_webrtc::set_phone_lock_state(st);
                                                                                                        info!("  Phone SyncLockStatus -> {st} (Lock_Status={ls})");
                                                                                                        if let Some(srv) = cast_servers.get(&0) {
                                                                                                            if ls == "1" {
                                                                                                                pending_unlock_screen_off = true;
                                                                                                                srv.trigger_unlock_prompt();
                                                                                                            } else {
                                                                                                                srv.reset_unlock_prompt();
                                                                                                                if pending_unlock_screen_off {
                                                                                                                    pending_unlock_screen_off = false;
                                                                                                                    info!("  Phone unlocked during cast (SyncLockStatus Lock_Status=0) — scheduling ColorOS CastScreenOff");
                                                                                                                    srv.schedule_cast_screen_off(1200);
                                                                                                                }
                                                                                                            }
                                                                                                        }
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            } else if msg.payload_text().contains("security_cover_state") {
                                                                                let text = msg.payload_text();
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                                                                                    if let Some(p_str) = v.get("dbs_msg_payload").and_then(|x| x.as_str()) {
                                                                                        if let Ok(p) = serde_json::from_str::<serde_json::Value>(p_str) {
                                                                                            if let Some(val_str) = p.get("value").and_then(|x| x.as_str()) {
                                                                                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(val_str) {
                                                                                                    if let Some(body_str) = val.get("msg_body").and_then(|x| x.as_str()) {
                                                                                                        if let Ok(body) = serde_json::from_str::<serde_json::Value>(body_str) {
                                                                                                            let scid = body.get("security_client_id").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                                                                                                            let show = body.get("security_show_cover").and_then(|x| x.as_bool()).unwrap_or(false);
                                                                                                            let path = format!("/tmp/oplus-connect-privacy-{scid}.flag");
                                                                                                            let _ = std::fs::write(&path, if show { "1" } else { "0" });
                                                                                                            info!("  Privacy cover state (cid={scid}) -> {show}");
                                                                                                        }
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            } else if let Some(phone_clip) = databus::extract_phone_clipboard(&msg.payload_text()) {
                                                                                match phone_clip {
                                                                                    databus::PhoneClipboard::Text(t) => clip_bridge.set_text_from_phone(&t).await,
                                                                                    databus::PhoneClipboard::Image(png) => clip_bridge.set_image_from_phone(&png).await,
                                                                                }
                                                                            } else if let Some(ev) = notifications::parse_notification_event(&msg.payload_text()) {
                                                                                notif_mgr.handle_event(ev).await;
                                                                            } else if msg.payload_text().contains("MaterialFlow") {
                                                                                let pt_txt = msg.payload_text();
                                                                                info!("  -> *** MaterialFlow RX *** {}", &pt_txt[..pt_txt.len().min(300)]);
                                                                                let mut queued_img_clip = false;
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&pt_txt) {
                                                                                    if let Some(p_str) = v.get("dbs_msg_payload").and_then(|x| x.as_str()) {
                                                                                        if let Ok(inner) = serde_json::from_str::<serde_json::Value>(p_str) {
                                                                                            let val_obj = match inner.get("value") {
                                                                                                Some(serde_json::Value::String(s)) => serde_json::from_str::<serde_json::Value>(s).ok(),
                                                                                                Some(o) => Some(o.clone()),
                                                                                                None => None,
                                                                                            };
                                                                                            if let Some(mf) = val_obj {
                                                                                                let fname = mf.get("filename").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                                                                                let furi = mf.get("fileuri").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                                                                                let fsize = mf.get("filesize").and_then(|x| x.as_u64()).unwrap_or(0);
                                                                                                let flc = fname.to_lowercase();
                                                                                                let is_img = flc.ends_with(".jpg") || flc.ends_with(".jpeg") || flc.ends_with(".png") || flc.ends_with(".webp");
                                                                                                if is_img && !furi.is_empty() && fsize <= 15 * 1024 * 1024 {
                                                                                                    queued_img_clip = true;
                                                                                                    let _ = cmd_tx_c.send(format!("get \"{}\"", furi.replace('"', "\\\"")));
                                                                                                    let clip_c = clip_bridge.clone();
                                                                                                    tokio::spawn(async move {
                                                                                                        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                                                                                                        let dl_path = std::path::PathBuf::from(&home)
                                                                                                            .join("Downloads")
                                                                                                            .join("O+Connect")
                                                                                                            .join(&fname);
                                                                                                        let mut last_len = 0u64;
                                                                                                        let mut stable = 0u8;
                                                                                                        for _ in 0..40 {
                                                                                                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                                                                                            if let Ok(md) = tokio::fs::metadata(&dl_path).await {
                                                                                                                let cur = md.len();
                                                                                                                if cur > 0 && ((fsize > 0 && cur >= fsize) || (cur == last_len && stable >= 2)) {
                                                                                                                    let png_res = if flc.ends_with(".png") {
                                                                                                                        tokio::fs::read(&dl_path).await.ok()
                                                                                                                    } else {
                                                                                                                        tokio::process::Command::new("ffmpeg")
                                                                                                                            .args(["-v", "error", "-i"])
                                                                                                                            .arg(&dl_path)
                                                                                                                            .args(["-f", "image2pipe", "-vcodec", "png", "-"])
                                                                                                                            .output()
                                                                                                                            .await
                                                                                                                            .ok()
                                                                                                                            .filter(|o| o.status.success() && !o.stdout.is_empty())
                                                                                                                            .map(|o| o.stdout)
                                                                                                                    };
                                                                                                                    if let Some(png) = png_res {
                                                                                                                        clip_c.set_image_from_phone(&png).await;
                                                                                                                    }
                                                                                                                    break;
                                                                                                                } else if cur == last_len && cur > 0 {
                                                                                                                    stable += 1;
                                                                                                                } else {
                                                                                                                    last_len = cur;
                                                                                                                    stable = 0;
                                                                                                                }
                                                                                                            }
                                                                                                        }
                                                                                                    });
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                                if !queued_img_clip {
                                                                                    clipboard::notify_desktop(
                                                                                        "O+ Connect • New Media on Phone",
                                                                                        "New screenshot or photo ready in O+ Connect",
                                                                                    )
                                                                                    .await;
                                                                                }
                                                                            } else if msg.payload_text().contains("Oplus_HeySynergy_ApplicationRelay_00") {
                                                                                let pt_txt = msg.payload_text();
                                                                                info!("  -> *** AppRelay Handoff RX *** {}", &pt_txt[..pt_txt.len().min(300)]);
                                                                                // If the handoff payload contains an http(s) URL, open it in the default browser
                                                                                if let Some(start) = pt_txt.find("https://").or_else(|| pt_txt.find("http://")) {
                                                                                    let url: String = pt_txt[start..]
                                                                                        .chars()
                                                                                        .take_while(|c| !matches!(c, '"' | '\\' | ' ' | '}' | ',' | '\n' | '\r'))
                                                                                        .collect();
                                                                                    if url.len() > 10 {
                                                                                        info!("  -> AppRelay opening URL in browser: {url}");
                                                                                        let _ = tokio::process::Command::new("xdg-open").arg(&url).spawn();
                                                                                        clipboard::notify_desktop("O+ Connect • App Relay", &format!("Opened {url}")).await;
                                                                                    }
                                                                                }
                                                                            } else if msg.payload_text().contains("Oplus_Wifi_NetShare") {
                                                                                let pt_txt = msg.payload_text();
                                                                                info!("  -> *** Instant Hotspot (Oplus_Wifi_NetShare) RX *** {}", &pt_txt[..pt_txt.len().min(300)]);
                                                                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&pt_txt) {
                                                                                    if let Some(p_str) = v.get("dbs_msg_payload").and_then(|x| x.as_str()) {
                                                                                        if let Ok(p) = serde_json::from_str::<serde_json::Value>(p_str) {
                                                                                            let entry = if let Some(arr) = p.as_array() {
                                                                                                arr.iter()
                                                                                                    .find(|e| e.get("connect_state").and_then(|s| s.as_i64()) == Some(1))
                                                                                                    .or_else(|| arr.first())
                                                                                            } else {
                                                                                                Some(&p)
                                                                                            };
                                                                                            if let Some(e) = entry {
                                                                                                let strip_q = |s: &str| s.trim().trim_matches('"').to_string();
                                                                                                let ssid = e
                                                                                                    .get("SSID")
                                                                                                    .or_else(|| e.get("ssid"))
                                                                                                    .or_else(|| e.get("wifiSsid"))
                                                                                                    .and_then(|x| x.as_str())
                                                                                                    .map(strip_q)
                                                                                                    .unwrap_or_default();
                                                                                                let pwd = e
                                                                                                    .get("password")
                                                                                                    .or_else(|| e.get("wifiPwd"))
                                                                                                    .or_else(|| e.get("presharedKey"))
                                                                                                    .and_then(|x| x.as_str())
                                                                                                    .map(strip_q)
                                                                                                    .unwrap_or_default();
                                                                                                if !ssid.is_empty() {
                                                                                                    let already_on = tokio::process::Command::new("nmcli")
                                                                                                        .args(["-t", "-f", "active,ssid", "dev", "wifi"])
                                                                                                        .output()
                                                                                                        .await
                                                                                                        .ok()
                                                                                                        .map(|o| {
                                                                                                            String::from_utf8_lossy(&o.stdout)
                                                                                                                .lines()
                                                                                                                .any(|l| l == format!("yes:{ssid}"))
                                                                                                        })
                                                                                                        .unwrap_or(false);
                                                                                                    if already_on {
                                                                                                        info!("  -> Instant Hotspot SSID={ssid:?} already active on Wi-Fi — skipping nmcli");
                                                                                                    } else {
                                                                                                        info!("  -> Instant Hotspot connecting via nmcli to SSID={ssid:?}");
                                                                                                        let mut cmd = tokio::process::Command::new("nmcli");
                                                                                                        cmd.args(["dev", "wifi", "connect", &ssid]);
                                                                                                        if !pwd.is_empty() {
                                                                                                            cmd.args(["password", &pwd]);
                                                                                                        }
                                                                                                        let _ = cmd.spawn();
                                                                                                        clipboard::notify_desktop(
                                                                                                            "O+ Connect • Instant Hotspot",
                                                                                                            &format!("Connecting to phone hotspot \"{ssid}\"..."),
                                                                                                        )
                                                                                                        .await;
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        Err(e) => {
                                                                            info!(
                                                                                "  -> DataBus decrypted (t={t}, {}B) non-DBR ({e}): hex={}",
                                                                                pt.len(),
                                                                                hex::encode(&pt[..pt.len().min(128)])
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                                Err(e) => {
                                                                    warn!(
                                                                        "  DataBus Session 8 decrypt failed: {e} ({}B) hex={}",
                                                                        full_msg.len(),
                                                                        hex::encode(&full_msg[..full_msg.len().min(64)])
                                                                    );
                                                                }
                                                            }
                                                        } else {
                                                            warn!("  DataBus Session 8 RX ({}B) before AppCipher init", full_msg.len());
                                                        }
                                                    }
                                                    sid => {
                                                        if oshare_router.lookup(sid).is_some() {
                                                            // OShare sessions (10, 11) use the same OAF AppCipher (0x04 + 2B + t_be64 + AES-128-GCM).
                                                            let decrypted = if full_msg.first() == Some(&0x04) {
                                                                if let Some(ref cipher) = app_cipher {
                                                                    match cipher.decrypt_frame(&full_msg) {
                                                                        Ok((t, pt)) => {
                                                                            // OShare compresses JSON payloads with GZIP (`1f 8b`).
                                                                            let plain = if pt.len() >= 2 && pt[0] == 0x1f && pt[1] == 0x8b {
                                                                                use std::io::Read;
                                                                                let mut dec = flate2::read::GzDecoder::new(pt.as_slice());
                                                                                let mut out = Vec::new();
                                                                                if dec.read_to_end(&mut out).is_ok() {
                                                                                    out
                                                                                } else {
                                                                                    pt
                                                                                }
                                                                            } else {
                                                                                pt
                                                                            };
                                                                            let preview: String = String::from_utf8_lossy(&plain).chars().take(600).collect();
                                                                            info!(
                                                                                "  -> *** DECRYPTED OSHARE (sid={sid}, t={t}, {}B) *** text={preview}",
                                                                                plain.len(),
                                                                            );
                                                                            if let Some(tx) = OSHARE_RX_TX.get() {
                                                                                let _ = tx.send(String::from_utf8_lossy(&plain).into_owned());
                                                                            }
                                                                            Some(plain)
                                                                        }
                                                                        Err(e) => {
                                                                            warn!("  OShare sid={sid} AppCipher decrypt failed: {e}");
                                                                            None
                                                                        }
                                                                    }
                                                                } else {
                                                                    None
                                                                }
                                                            } else {
                                                                None
                                                            };
                                                            let payload_for_router = decrypted.as_deref().unwrap_or(&full_msg);
                                                            let replies = oshare_router.handle_data(sid, payload_for_router);
                                                            for reply_bytes in replies {
                                                                let out_bytes = if decrypted.is_some() {
                                                                    if let Some(ref mut cipher) = app_cipher {
                                                                        cipher.encrypt_frame_compact(&reply_bytes).unwrap_or(reply_bytes)
                                                                    } else {
                                                                        reply_bytes
                                                                    }
                                                                } else {
                                                                    reply_bytes
                                                                };
                                                                let frame = oaf::frame_tl_data(sid, &out_bytes);
                                                                info!("  <- TX OShare RPC on session={sid} ({}B)", frame.len());
                                                                let _ = stream.write_all(&frame).await;
                                                            }
                                                            if !pending_oshare_raw.is_empty() {
                                                                if let (Some(os_sid), Some(ref mut cipher)) = (oshare_router.ctrl_sid, app_cipher.as_mut()) {
                                                                    for queued in pending_oshare_raw.drain(..) {
                                                                        if let Ok(enc) = cipher.encrypt_frame_compact(queued.as_bytes()) {
                                                                            let frame = oaf::frame_tl_data(os_sid, &enc);
                                                                            info!("  <- TX Flushed queued OShare RAW on sid={os_sid} ({}B)", frame.len());
                                                                            let _ = stream.write_all(&frame).await;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            let preview =
                                                                String::from_utf8_lossy(&full_msg);
                                                            info!(
                                                                "  -> OAF Session {sid} RX ({}B): hex={} text={:?}",
                                                                full_msg.len(),
                                                                hex::encode(&full_msg[..full_msg.len().min(128)]),
                                                                &preview[..preview.len().min(200)]
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            warn!(
                                                "OAF TL decode error: {e} raw={}",
                                                hex::encode(&payload)
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("DataTrans :{port} read error from {peer}: {e}");
                        break;
                    }
                }
                }
            }
        });
    }
}

/// Parse one or more file paths from a CLI argument string (handles quotes and `\ ` escapes).
/// When the phone is connected over USB (`adb reverse` -> `127.0.0.1`), dynamically reverse-forward
/// ephemeral server ports (Odmf cast signaling / OShare upload server) over the USB ADB cable.
async fn maybe_adb_reverse_usb_port(local_ip: &str, port: u16) {
    if local_ip != "127.0.0.1" {
        return;
    }
    if let Ok(out) = tokio::process::Command::new("adb").arg("devices").output().await {
        let serial = String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .find_map(|line| {
                let mut parts = line.split_whitespace();
                let s = parts.next()?;
                let st = parts.next()?;
                if st == "device" && !s.contains(':') {
                    Some(s.to_string())
                } else {
                    None
                }
            });
        if let Some(serial) = serial {
            let spec = format!("tcp:{port}");
            let _ = tokio::process::Command::new("adb")
                .args(["-s", &serial, "reverse", &spec, &spec])
                .output()
                .await;
            info!("  USB ADB reverse enabled for {serial} port {port}");
        }
    }
}

fn split_cli_paths(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.trim().chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => {
                quote = None;
            }
            Some(_) => cur.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    // If the user pasted an unquoted path with spaces that exists as a whole, treat it as one path.
    if out.len() > 1 {
        let trimmed = input.trim().trim_matches(|c| c == '\'' || c == '"');
        if std::path::Path::new(trimmed).exists() {
            return vec![trimmed.to_string()];
        }
    }
    out
}

fn parse_sdp_header(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix(&prefix)
            .map(|v| v.trim().to_string())
    })
}

fn build_lan_sdp_packet(method: &str, pc_name: &str, account_digest: &str) -> String {
    let ad = if account_digest.is_empty() {
        "000000"
    } else {
        account_digest
    };
    format!(
        "{method} * HTTP/1.1\r\nMAN: \"sdp/1\"\r\nNS: scp.device\r\nDSP: 10151\r\nCSP: 10152\r\nDMS: 0\r\nPDID: 001122334455\r\nAD: {ad}\r\nDT: 11\r\nDN: {pc_name}\r\n\r\n"
    )
}

async fn handle_tcp_probe(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    pc_name: String,
    device_store: SharedStore,
    discovery_reg: discovery::SharedDiscovery,
    databus_tx: tokio::sync::broadcast::Sender<String>,
) {
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(0)) => {
            info!("TCP Probe {peer}: closed without sending data");
        }
        Ok(Ok(n)) => {
            let data = &buf[..n];
            let text = String::from_utf8_lossy(data);
            info!(
                "TCP Probe RX ({n}B) from {peer}: text={:?} hex={}",
                text,
                hex::encode(&data[..n.min(128)])
            );
            let peer_ad = parse_sdp_header(&text, "AD").unwrap_or_default();
            if let Some(pdid) = parse_sdp_header(&text, "PDID") {
                {
                    let mut st = device_store.write().await;
                    let _ = st.update_lan_hint(&pdid, &peer.ip().to_string(), &peer_ad);
                }
                let dn = parse_sdp_header(&text, "DN");
                let csp = parse_sdp_header(&text, "CSP").and_then(|v| v.parse::<u16>().ok());
                let dt = parse_sdp_header(&text, "DT").and_then(|v| v.parse::<u8>().ok());
                discovery::record_lan_sdp_beacon(
                    &discovery_reg,
                    &databus_tx,
                    &device_store,
                    &peer.ip().to_string(),
                    &pdid,
                    dn.as_deref(),
                    if peer_ad.is_empty() { None } else { Some(peer_ad.as_str()) },
                    csp,
                    dt,
                )
                .await;
            }
            let method = if text.starts_with("SENSELESS ") {
                Some("SENSELESS-ACK")
            } else if text.starts_with("QUERY ") {
                Some("ANNOUNCE")
            } else if text.starts_with("PING ") {
                Some("PONG")
            } else {
                None
            };
            if let Some(reply_method) = method {
                let reply = build_lan_sdp_packet(reply_method, &pc_name, &peer_ad);
                info!("  <- TX TCP Probe {reply_method} ({}B) to {peer}", reply.len());
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }
        Ok(Err(e)) => warn!("TCP Probe {peer} read error: {e}"),
        Err(_) => info!("TCP Probe {peer}: read timeout (0B sent by peer)"),
    }
}

/// UDP LanSdp multicast (`239.255.255.250:10150`) responder + periodic `SENSELESS` auto-reconnect beacon.
async fn run_udp_lansdp_and_senseless(
    port: u16,
    pc_name: String,
    device_store: SharedStore,
    is_connected: Arc<AtomicBool>,
    discovery_reg: discovery::SharedDiscovery,
    databus_tx: tokio::sync::broadcast::Sender<String>,
) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(("0.0.0.0", port)).await?;
    let mcast_addr: std::net::Ipv4Addr = "239.255.255.250".parse()?;
    let _ = sock.join_multicast_v4(mcast_addr, std::net::Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_multicast_loop_v4(false);
    info!("LanSdp UDP multicast listener bound on 0.0.0.0:{port} (group 239.255.255.250)");

    let mut rx_buf = [0u8; 4096];
    let mut beacon_tick = tokio::time::interval(std::time::Duration::from_secs(5));

    loop {
        tokio::select! {
            recv_res = sock.recv_from(&mut rx_buf) => {
                if let Ok((n, peer)) = recv_res {
                    let text = String::from_utf8_lossy(&rx_buf[..n]);
                    if text.contains("PDID: 001122334455") {
                        continue; // Ignore own multicast echo
                    }
                    let peer_ad = parse_sdp_header(&text, "AD").unwrap_or_default();
                    if let Some(pdid) = parse_sdp_header(&text, "PDID") {
                        {
                            let mut st = device_store.write().await;
                            let _ = st.update_lan_hint(&pdid, &peer.ip().to_string(), &peer_ad);
                        }
                        let dn = parse_sdp_header(&text, "DN");
                        let csp = parse_sdp_header(&text, "CSP").and_then(|v| v.parse::<u16>().ok());
                        let dt = parse_sdp_header(&text, "DT").and_then(|v| v.parse::<u8>().ok());
                        discovery::record_lan_sdp_beacon(
                            &discovery_reg,
                            &databus_tx,
                            &device_store,
                            &peer.ip().to_string(),
                            &pdid,
                            dn.as_deref(),
                            if peer_ad.is_empty() { None } else { Some(peer_ad.as_str()) },
                            csp,
                            dt,
                        )
                        .await;
                    }
                    let reply_method = if text.starts_with("SENSELESS ") {
                        Some("SENSELESS-ACK")
                    } else if text.starts_with("QUERY ") {
                        Some("ANNOUNCE")
                    } else {
                        None
                    };
                    if let Some(rm) = reply_method {
                        let reply = build_lan_sdp_packet(rm, &pc_name, &peer_ad);
                        info!("LanSdp UDP RX from {peer} -> TX {rm}");
                        let _ = sock.send_to(reply.as_bytes(), peer).await;
                    }
                }
            }
            _ = beacon_tick.tick() => {
                if is_connected.load(Ordering::SeqCst) || !ble_adv::is_auto_connect_enabled() {
                    continue;
                }
                let peers: Vec<(String, String)> = {
                    let st = device_store.read().await;
                    st.devices
                        .values()
                        .map(|d| (d.last_ip.clone(), d.account_digest.clone()))
                        .collect()
                };
                if peers.is_empty() {
                    continue;
                }
                for (ip, ad) in peers {
                    let pkt = build_lan_sdp_packet("SENSELESS", &pc_name, &ad);
                    // 1) Multicast SENSELESS
                    let _ = sock.send_to(pkt.as_bytes(), (mcast_addr, port)).await;
                    // 2) Directed UDP SENSELESS to phone's SDP/DSP ports (10150 & 10151)
                    if !ip.is_empty() {
                        let _ = sock.send_to(pkt.as_bytes(), format!("{ip}:10150")).await;
                        let _ = sock.send_to(pkt.as_bytes(), format!("{ip}:10151")).await;
                        // 3) Directed TCP SENSELESS probe to phone's SDP port (10150/10151)
                        let ip_c = ip.clone();
                        let pkt_c = pkt.clone();
                        tokio::spawn(async move {
                            for target_port in [10150u16, 10151u16] {
                                if let Ok(Ok(mut s)) = tokio::time::timeout(
                                    std::time::Duration::from_millis(600),
                                    TcpStream::connect((ip_c.as_str(), target_port)),
                                )
                                .await
                                {
                                    let _ = s.write_all(pkt_c.as_bytes()).await;
                                    let _ = s.flush().await;
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        }
    }
}

/// Read a single SCP frame from a TCP stream (with a 5-second timeout).
async fn read_one_scp_frame(stream: &mut TcpStream, rx_buf: &mut Vec<u8>) -> anyhow::Result<scp::ScpFrame> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((frame, consumed)) = scp::ScpFrame::parse(rx_buf) {
            rx_buf.drain(..consumed);
            return Ok(frame);
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow::anyhow!("SCP client read timeout"))??;
        if n == 0 {
            anyhow::bail!("SCP peer closed connection");
        }
        rx_buf.extend_from_slice(&tmp[..n]);
    }
}

/// Outbound PC -> Phone SCP auto-reconnect (`<phone_ip>:10152`) matching `O+Connect Service`'s
/// `open_senseless_connection` + `"reconnect interact hello"`.
async fn connect_to_phone_scp(
    phone_ip: &str,
    scp_port: u16,
    pc_name: &str,
    dev: &store::PairedDevice,
    shared_ksc: SharedKsc,
    device_store: SharedStore,
) -> anyhow::Result<()> {
    let addr = format!("{phone_ip}:{scp_port}");
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("TCP connect timeout to {addr}"))??;
    info!("SCP Auto-Reconnect: TCP connected to phone {addr}");

    // AgentClient::get_agent_address("com.heytap.accessory", "active_connection")
    // = last 4 bytes of SHA-256 = 0x7b08ad12 (required by phone's SCP server to route to active_connection).
    let session_id: u32 = 0x7b08_ad12;
    let seq_id: i32 = rand::random();
    let mut rx_buf = Vec::with_capacity(4096);

    // 1. Client HELLO (b0=0x40, b1=0x30 [isServer=0], flags=0x0002)
    let hello = scp::ScpHelloData {
        seq_id,
        channel_name: "active_connection".to_string(),
        package_name: "com.heytap.accessory".to_string(),
        field4: String::new(),
        field5: String::new(),
    };
    let hello_wrap = scp::ScpWrapData {
        msg_type: scp::msg_type::HELLO,
        data: hello.encode_to_vec(),
    };
    let hello_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x30,
        flags_or_type: 0x0002,
        reserved: 0,
        session_id,
        payload: hello_wrap.encode_to_vec(),
    };
    stream.write_all(&hello_frame.encode()).await?;
    let f_hello = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    let w_hello = scp::ScpWrapData::decode(f_hello.payload.as_slice())?;
    info!("SCP Auto-Reconnect: <- Server HELLO msg_type={}", w_hello.msg_type);
    if w_hello.msg_type != scp::msg_type::HELLO {
        anyhow::bail!("Expected Server HELLO (0), got {}", w_hello.msg_type);
    }

    // 2. Client SYNC (key_type=1 UKEY2, device_type=11 Mac, active_trigger_mode=1, link_type=1)
    // When dialing over USB ADB loopback (`127.0.0.1`), pass `custom_data = ScpCustomPort { port: 46890 }`
    // (a port outside ColorOS's `le/a.c` `[46888, 47888, 48888]` pool, which otherwise resets back to 46888)
    // so the phone's OAF DataTrans dials `127.0.0.1:46890` (`adb reverse`'d straight to our PC).
    let custom_data = if phone_ip == "127.0.0.1" {
        scp::ScpCustomPort { port: 46890 }.encode_to_vec()
    } else {
        vec![]
    };
    let sync = scp::ScpSyncData {
        device_name: pc_name.to_string(),
        key_type: scp::key_type::UKEY2,
        custom_data,
        device_type: 11,
        active_trigger_mode: 1,
        model_id: "93CA67".to_string(),
        link_type: 1,
    };
    let sync_wrap = scp::ScpWrapData {
        msg_type: scp::msg_type::SYNC,
        data: sync.encode_to_vec(),
    };
    let sync_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x30,
        flags_or_type: 0,
        reserved: 0,
        session_id,
        payload: sync_wrap.encode_to_vec(),
    };
    stream.write_all(&sync_frame.encode()).await?;
    let f_sync = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    let w_sync = scp::ScpWrapData::decode(f_sync.payload.as_slice())?;
    info!("SCP Auto-Reconnect: <- Server SYNC msg_type={}", w_sync.msg_type);
    if w_sync.msg_type != scp::msg_type::SYNC {
        anyhow::bail!("Expected Server SYNC (1), got {}", w_sync.msg_type);
    }

    // 3. UKEY2 ClientInit
    let (ukey_cli, raw_client_init) = ukey2::Ukey2Client::start()?;
    let uinit_wrap = scp::ScpWrapData {
        msg_type: scp::msg_type::UKEY2_INIT,
        data: raw_client_init,
    };
    let uinit_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x30,
        flags_or_type: 0,
        reserved: 0,
        session_id,
        payload: uinit_wrap.encode_to_vec(),
    };
    stream.write_all(&uinit_frame.encode()).await?;
    let f_sinit = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    let w_sinit = scp::ScpWrapData::decode(f_sinit.payload.as_slice())?;
    if w_sinit.msg_type != scp::msg_type::UKEY2_INIT {
        anyhow::bail!("Expected Server UKEY2_INIT (3), got {}", w_sinit.msg_type);
    }

    // 4. UKEY2 ClientFinished
    let (raw_client_finished, keys) = ukey_cli.handle_server_init(&w_sinit.data)?;
    let ufin_wrap = scp::ScpWrapData {
        msg_type: scp::msg_type::UKEY2_FINISHED,
        data: raw_client_finished,
    };
    let ufin_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x30,
        flags_or_type: 0,
        reserved: 0,
        session_id,
        payload: ufin_wrap.encode_to_vec(),
    };
    stream.write_all(&ufin_frame.encode()).await?;
    let f_sfin = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    let w_sfin = scp::ScpWrapData::decode(f_sfin.payload.as_slice())?;
    info!("SCP Auto-Reconnect: <- Server UKEY2_FINISHED msg_type={}", w_sfin.msg_type);

    // 5. Encrypted Client SYNC_SECURE (reusing our saved KSC + alias, or generating fresh if empty)
    let ksc_bytes = hex::decode(&dev.ksc_hex).unwrap_or_else(|_| {
        let mut b = vec![0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        b
    });
    let ksc_alias_bytes = hex::decode(&dev.ksc_alias_hex).unwrap_or_else(|_| {
        let mut b = vec![0u8; 6];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        b
    });
    let sec_req = scp::ScpSyncSecure {
        device_id: "001122334455".to_string(),
        ksc: ksc_bytes.clone(),
        ksc_alias: ksc_alias_bytes.clone(),
    };
    let sec_wrap = scp::ScpWrapData {
        msg_type: scp::msg_type::SYNC_SECURE,
        data: sec_req.encode_to_vec(),
    };
    let sec_ct = keys.encrypt_scp(&sec_wrap.encode_to_vec(), false)?;
    let sec_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x38, // enc=1, isServer=0
        flags_or_type: 0,
        reserved: 0,
        session_id,
        payload: sec_ct,
    };
    stream.write_all(&sec_frame.encode()).await?;
    let f_sec = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    if (f_sec.b1 & 0x08) == 0 {
        if let Ok(w) = scp::ScpWrapData::decode(f_sec.payload.as_slice()) {
            if w.msg_type == scp::msg_type::DISCONNECT {
                let d = scp::ScpDisconnectData::decode(w.data.as_slice()).ok();
                anyhow::bail!("Phone disconnected during SYNC_SECURE: {d:?}");
            }
        }
        anyhow::bail!("Expected encrypted Server SYNC_SECURE, got b1=0x{:02x}", f_sec.b1);
    }
    let (pt_sec, _) = keys.decrypt_scp(&f_sec.payload)?;
    let w_sec = scp::ScpWrapData::decode(pt_sec.as_slice())?;
    if let Ok(phone_sec) = scp::ScpSyncSecure::decode(w_sec.data.as_slice()) {
        info!(
            "SCP Auto-Reconnect: <- Server SYNC_SECURE device_id={:?} ksc={}B alias={}",
            phone_sec.device_id,
            phone_sec.ksc.len(),
            hex::encode(&phone_sec.ksc_alias)
        );
        if !phone_sec.ksc.is_empty() {
            *shared_ksc.write().await = Some(phone_sec.ksc.clone());
            let mut st = device_store.write().await;
            let mut updated = dev.clone();
            updated.device_id = phone_sec.device_id.to_uppercase();
            updated.ksc_hex = hex::encode(&phone_sec.ksc);
            updated.ksc_alias_hex = hex::encode(&phone_sec.ksc_alias);
            let _ = st.upsert(updated);
        }
    }

    // 6. Encrypted INTERACT: "interact hello" (b1=0x39: enc=1, struct=1, isServer=0)
    let interact_ct = keys.encrypt_scp(b"interact hello", false)?;
    let interact_frame = scp::ScpFrame {
        b0: 0x40,
        b1: 0x39,
        flags_or_type: 0,
        reserved: 0,
        session_id,
        payload: interact_ct,
    };
    stream.write_all(&interact_frame.encode()).await?;
    info!("SCP Auto-Reconnect: -> TX 'interact hello'");

    let f_act = read_one_scp_frame(&mut stream, &mut rx_buf).await?;
    if (f_act.b1 & 0x08) != 0 {
        let (pt_act, _) = keys.decrypt_scp(&f_act.payload)?;
        let txt = String::from_utf8_lossy(&pt_act);
        info!("SCP Auto-Reconnect: <- Server INTERACT reply: {:?}", txt);
        if txt.contains("accept") {
            info!("*** SCP AUTO-RECONNECT ACCEPTED BY PHONE! ***");
            // Keep SCP socket briefly open while phone dials our OAF DataTrans :46888
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            return Ok(());
        } else {
            anyhow::bail!("Phone rejected auto-reconnect interact: {:?}", txt);
        }
    } else if let Ok(w) = scp::ScpWrapData::decode(f_act.payload.as_slice()) {
        if w.msg_type == scp::msg_type::DISCONNECT {
            let d = scp::ScpDisconnectData::decode(w.data.as_slice()).ok();
            anyhow::bail!("Phone disconnected after interact: {d:?}");
        }
    }
    Ok(())
}

/// Background auto-reconnect task: periodically attempts outbound SCP `reconnect interact hello`
/// when disconnected and a paired device is known.
async fn run_auto_reconnect_loop(
    scp_port: u16,
    pc_name: String,
    shared_ksc: SharedKsc,
    device_store: SharedStore,
    is_connected: Arc<AtomicBool>,
    connect_coord: Arc<discovery::ConnectCoordinator>,
) {
    // Wait briefly for listeners to come up
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut backoff_secs = 8u64;
    loop {
        if !is_connected.load(Ordering::SeqCst) && ble_adv::is_auto_connect_enabled() {
            let devs: Vec<store::PairedDevice> = {
                let st = device_store.read().await;
                st.devices.values().cloned().collect()
            };
            for dev in devs {
                if is_connected.load(Ordering::SeqCst) {
                    continue;
                }
                // Build ordered candidate IPs: skip unreachable 172.31.* USB TUN IP if `oplus_usb0` is down,
                // and always fall back to `last_lan_ip` so switching USB -> Wi-Fi reconnects immediately.
                let usb_tun_up = std::path::Path::new("/sys/class/net/oplus_usb0").exists();
                let mut candidates: Vec<String> = Vec::new();
                if !dev.last_ip.is_empty() && (!dev.last_ip.starts_with("172.31.") || usb_tun_up) {
                    candidates.push(dev.last_ip.clone());
                }
                if !dev.last_lan_ip.is_empty() && !candidates.contains(&dev.last_lan_ip) {
                    candidates.push(dev.last_lan_ip.clone());
                }
                if candidates.is_empty() {
                    continue;
                }
                let mut connected_ok = false;
                for target_ip in candidates {
                    if is_connected.load(Ordering::SeqCst) {
                        connected_ok = true;
                        break;
                    }
                    let Some(_lease) = connect_coord
                        .try_acquire(&is_connected, &target_ip, &dev.device_id)
                        .await
                    else {
                        info!("Auto-Reconnect: skipping {target_ip} (already connected or connect in-flight)");
                        connected_ok = true;
                        break;
                    };
                    info!(
                        "Auto-Reconnect: attempting zero-tap SCP connect to {} ({}:{})...",
                        dev.device_name, target_ip, scp_port
                    );
                    match connect_to_phone_scp(
                        &target_ip,
                        scp_port,
                        &pc_name,
                        &dev,
                        shared_ksc.clone(),
                        device_store.clone(),
                    )
                    .await
                    {
                        Ok(()) => {
                            connected_ok = true;
                            break;
                        }
                        Err(e) => {
                            info!("Auto-Reconnect attempt to {target_ip} failed: {e}");
                        }
                    }
                }
                if connected_ok {
                    backoff_secs = 8;
                } else {
                    backoff_secs = (backoff_secs * 2).min(30);
                }
            }
        } else {
            backoff_secs = 8;
        }
        tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
    }
}

async fn run_heartbeat_server(port: u16) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    info!("Heartbeat TCP listener bound on 0.0.0.0:{port}");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        info!("Heartbeat connection from {peer}");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                if text.starts_with("PING ") {
                    let pong = "PONG * HTTP/1.1\r\nMAN: \"sdp/1\"\r\n\r\n";
                    let _ = stream.write_all(pong.as_bytes()).await;
                    let _ = stream.flush().await;
                } else {
                    info!("Heartbeat RX {} bytes from {}: {:?}", n, peer, text);
                }
            }
        });
    }
}

/// Enable Linux TCP keepalive on an accepted OAF socket so sudden phone power-off / Wi-Fi drop
/// is detected within ~17 seconds (8s idle + 3 * 3s probes) instead of hanging for 2 hours.
fn enable_tcp_keepalive(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn setsockopt(
                sockfd: i32,
                level: i32,
                optname: i32,
                optval: *const std::ffi::c_void,
                optlen: u32,
            ) -> i32;
        }
        const SOL_SOCKET: i32 = 1;
        const SO_KEEPALIVE: i32 = 9;
        const IPPROTO_TCP: i32 = 6;
        const TCP_KEEPIDLE: i32 = 4;
        const TCP_KEEPINTVL: i32 = 5;
        const TCP_KEEPCNT: i32 = 6;
        let fd = stream.as_raw_fd();
        let one: i32 = 1;
        let idle: i32 = 8;
        let intvl: i32 = 3;
        let cnt: i32 = 3;
        unsafe {
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one as *const _ as _, 4);
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle as *const _ as _, 4);
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl as *const _ as _, 4);
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt as *const _ as _, 4);
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "oplus_connectd=info".into()),
        )
        .init();

    let args = Args::parse();

    if let Some(cmd) = args.send {
        let mut sock = UnixStream::connect(&args.ctl_sock).await?;
        sock.write_all(format!("{cmd}\n").as_bytes()).await?;
        sock.flush().await?;
        println!("Sent to {}: {cmd}", args.ctl_sock);
        return Ok(());
    }

    let qr_payload = qr::LanConnectQr {
        lan_connect: qr::QrInfo {
            addr: format!("{}:{}", args.ip, args.scp_port),
            ssid: args.ssid.clone(),
            dvd: "001122334455".to_string(),
            d_type: args.d_type,
            name: args.name.clone(),
            model: "93CA67".to_string(),
            ver: args.ver,
            acc: "000000".to_string(),
            cp: "mac".to_string(),
            lang: "en-US".to_string(),
        },
    };

    let _ = std::fs::write("/tmp/oplus-connectd-state.json", r#"{"connected":false}"#);
    if let Ok(qr_json) = serde_json::to_string(&qr_payload) {
        let _ = std::fs::write("/tmp/oplus-connectd-qr.json", qr_json);
    }
    let url = qr_payload.build_url(&args.base_url);
    println!("\n=== O+ Connect Linux QR Payload ===\n{url}\n");
    match qr::render_terminal_qr(&url) {
        Ok(rendered) => println!("{rendered}\n"),
        Err(e) => error!("Failed to render QR: {e}"),
    }

    let shared_ksc: SharedKsc = Arc::new(RwLock::new(None));
    let device_store: SharedStore = Arc::new(RwLock::new(store::PairedDeviceStore::load()));
    {
        let count = device_store.read().await.devices.len();
        if count > 0 {
            info!("Loaded {count} persisted paired device(s) from {:?}", store::PairedDeviceStore::default_path());
        }
    }

    let (cmd_tx, _) = tokio::sync::broadcast::channel::<String>(32);
    {
        let cmd_tx_stdin = cmd_tx.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let _ = cmd_tx_stdin.send(line);
            }
        });
    }

    {
        let cmd_tx_ctl = cmd_tx.clone();
        let ctl_path = args.ctl_sock.clone();
        tokio::spawn(async move {
            let _ = std::fs::remove_file(&ctl_path);
            match UnixListener::bind(&ctl_path) {
                Ok(listener) => {
                    info!("Control Unix socket listening on {ctl_path}");
                    loop {
                        if let Ok((stream, _)) = listener.accept().await {
                            let tx = cmd_tx_ctl.clone();
                            tokio::spawn(async move {
                                use tokio::io::AsyncBufReadExt;
                                let mut lines = tokio::io::BufReader::new(stream).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        let _ = tx.send(trimmed.to_string());
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => warn!("Failed to bind control socket {ctl_path}: {e}"),
            }
        });
    }

    let (oshare_rx_tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let _ = OSHARE_RX_TX.set(oshare_rx_tx.clone());
    {
        let cmd_tx_os = cmd_tx.clone();
        let oshare_rx_tx_srv = oshare_rx_tx.clone();
        tokio::spawn(async move {
            let sock_path = "/tmp/oplus-connectd-oshare.sock";
            let _ = std::fs::remove_file(sock_path);
            match UnixListener::bind(sock_path) {
                Ok(listener) => {
                    info!("OShare raw JSON bridge listening on {sock_path}");
                    loop {
                        if let Ok((stream, _)) = listener.accept().await {
                            let tx = cmd_tx_os.clone();
                            let mut rx = oshare_rx_tx_srv.subscribe();
                            tokio::spawn(async move {
                                use tokio::io::AsyncBufReadExt;
                                let (rd, mut wr) = stream.into_split();
                                let write_task = tokio::spawn(async move {
                                    while let Ok(json_line) = rx.recv().await {
                                        let mut out = json_line.replace('\n', "");
                                        out.push('\n');
                                        if wr.write_all(out.as_bytes()).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                let mut lines = tokio::io::BufReader::new(rd).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        let _ = tx.send(format!("oshare_raw {trimmed}"));
                                    }
                                }
                                write_task.abort();
                            });
                        }
                    }
                }
                Err(e) => warn!("Failed to bind OShare bridge socket {sock_path}: {e}"),
            }
        });
    }

    let (databus_rx_tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let _ = DATABUS_RX_TX.set(databus_rx_tx.clone());
    let _ = DATABUS_REPLAY_CACHE.set(std::sync::Mutex::new(Vec::new()));
    let discovery_reg: discovery::SharedDiscovery =
        Arc::new(RwLock::new(discovery::DiscoveryRegistry::new()));
    let connect_coord = discovery::ConnectCoordinator::new();
    {
        let databus_rx_srv = databus_rx_tx.clone();
        let disc_srv = discovery_reg.clone();
        tokio::spawn(async move {
            let sock_path = "/tmp/oplus-connectd-databus.sock";
            let _ = std::fs::remove_file(sock_path);
            match UnixListener::bind(sock_path) {
                Ok(listener) => {
                    info!("DataBus JSON bridge listening on {sock_path}");
                    loop {
                        if let Ok((mut stream, _)) = listener.accept().await {
                            let mut rx = databus_rx_srv.subscribe();
                            let cached: Vec<String> = DATABUS_REPLAY_CACHE
                                .get()
                                .and_then(|m| m.lock().ok())
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            let disc_snapshot = disc_srv.read().await.snapshot_found_events();
                            tokio::spawn(async move {
                                for json_line in cached.into_iter().chain(disc_snapshot.into_iter()) {
                                    let mut out = json_line.replace('\n', "");
                                    out.push('\n');
                                    if stream.write_all(out.as_bytes()).await.is_err() {
                                        return;
                                    }
                                }
                                while let Ok(json_line) = rx.recv().await {
                                    let mut out = json_line.replace('\n', "");
                                    out.push('\n');
                                    if stream.write_all(out.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => warn!("Failed to bind DataBus bridge socket {sock_path}: {e}"),
            }
        });
    }

    let is_connected = Arc::new(AtomicBool::new(false));

    {
        let disc_eng = discovery_reg.clone();
        let tx_eng = databus_rx_tx.clone();
        let st_eng = device_store.clone();
        let scp_p = args.scp_port;
        tokio::spawn(async move {
            discovery::run_discovery_engine(disc_eng, tx_eng, st_eng, scp_p).await;
        });
    }

    {
        let scp_p = args.scp_port;
        let pc_n = args.name.clone();
        let ksc_c = shared_ksc.clone();
        let st_c = device_store.clone();
        let conn_c = is_connected.clone();
        let coord_c = connect_coord.clone();
        tokio::spawn(async move {
            run_auto_reconnect_loop(scp_p, pc_n, ksc_c, st_c, conn_c, coord_c).await;
        });
    }

    // Global control-socket handler for commands that must work even when disconnected (e.g. `connect <ip> [port]`)
    {
        let mut ctl_rx = cmd_tx.subscribe();
        let scp_p = args.scp_port;
        let pc_n = args.name.clone();
        let ksc_c = shared_ksc.clone();
        let st_c = device_store.clone();
        let conn_c = is_connected.clone();
        let coord_c = connect_coord.clone();
        let disc_c = discovery_reg.clone();
        let usb_tun_slot: Arc<tokio::sync::Mutex<Option<usb_tun::UsbTunHandle>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        tokio::spawn(async move {
            while let Ok(cmdline) = ctl_rx.recv().await {
                let trimmed = cmdline.trim();
                if trimmed == "connect" || trimmed.starts_with("connect ") {
                    if conn_c.load(Ordering::SeqCst) {
                        info!("Control `connect` ignored: already connected");
                        continue;
                    }
                    let arg = trimmed.strip_prefix("connect").unwrap_or("").trim().to_string();
                    let dev = {
                        let st = st_c.read().await;
                        st.devices.values().next().cloned()
                    };
                    let Some(dev) = dev else {
                        warn!("Control `connect` requested but no paired device is stored yet");
                        continue;
                    };
                    let is_usb_req = arg == "usb" || arg.starts_with("127.0.0.1:");
                    let tokens: Vec<&str> = arg.split_whitespace().collect();
                    let (mut target_ip, mut target_port) = if arg.is_empty() || arg == "usb" {
                        (dev.last_ip.clone(), scp_p)
                    } else if tokens.len() >= 2 {
                        let p = tokens[1].parse::<u16>().unwrap_or(scp_p);
                        (tokens[0].to_string(), p)
                    } else if let Some((ip, p_str)) = arg.rsplit_once(':') {
                        (ip.to_string(), p_str.parse::<u16>().unwrap_or(scp_p))
                    } else if let Some((resolved_ip, resolved_port)) =
                        disc_c.read().await.resolve_target(&arg)
                    {
                        (resolved_ip, resolved_port)
                    } else {
                        (arg, scp_p)
                    };
                    let pc_name = pc_n.clone();
                    let ksc = ksc_c.clone();
                    let store = st_c.clone();
                    let tun_slot = usb_tun_slot.clone();
                    let conn_flag = conn_c.clone();
                    let coord = coord_c.clone();
                    tokio::spawn(async move {
                        if is_usb_req {
                            // Try official `usbtun_ipv4` / `vgate0` tunnel first for full native TCP+UDP over USB
                            let mut guard = tun_slot.lock().await;
                            if let Some(old) = guard.take() {
                                old.stop();
                            }
                            match usb_tun::start_usb_tun().await {
                                Ok(handle) => {
                                    target_ip = handle.phone_ip.to_string();
                                    target_port = scp_p;
                                    *guard = Some(handle);
                                    drop(guard);
                                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                                }
                                Err(e) => {
                                    drop(guard);
                                    info!("USB TUN (`usbtun_ipv4`) unavailable ({e}); falling back to ADB TCP loopback {target_ip}:{target_port}");
                                }
                            }
                        }
                        if target_ip.is_empty() {
                            warn!("Control `connect` has no target IP");
                            return;
                        }
                        let Some(_lease) = coord
                            .try_acquire(&conn_flag, &target_ip, &dev.device_id)
                            .await
                        else {
                            info!("Control `connect` deduplicated: already connected or connecting to {target_ip} ({})", dev.device_id);
                            return;
                        };
                        info!("Control `connect`: dialing phone SCP at {target_ip}:{target_port}...");
                        match connect_to_phone_scp(&target_ip, target_port, &pc_name, &dev, ksc, store).await {
                            Ok(()) => info!("Control `connect` to {target_ip}:{target_port} succeeded!"),
                            Err(e) => warn!("Control `connect` to {target_ip}:{target_port} failed: {e}"),
                        }
                    });
                }
            }
        });
    }

    for dt_port in [46888u16, 47888, 48888, 46890] {
        let ksc_clone = shared_ksc.clone();
        let store_clone = device_store.clone();
        let pc_name_dt = args.name.clone();
        let cmd_tx_dt = cmd_tx.clone();
        let conn_dt = is_connected.clone();
        tokio::spawn(async move {
            if let Err(e) = run_datatrans_server(dt_port, ksc_clone, store_clone, pc_name_dt, cmd_tx_dt, conn_dt).await {
                error!("OAF DataTrans server on :{dt_port} failed: {e}");
            }
        });
    }

    let hb_port = args.heartbeat_port;
    tokio::spawn(async move {
        if let Err(e) = run_heartbeat_server(hb_port).await {
            error!("Heartbeat server failed: {e}");
        }
    });

    let probe_port = args.probe_port;
    let pc_name_probe = args.name.clone();
    let store_probe = device_store.clone();
    let disc_probe = discovery_reg.clone();
    let tx_probe = databus_rx_tx.clone();
    tokio::spawn(async move {
        match TcpListener::bind(("0.0.0.0", probe_port)).await {
            Ok(listener) => {
                info!("TCP Probe listener bound on 0.0.0.0:{probe_port}");
                loop {
                    if let Ok((stream, peer)) = listener.accept().await {
                        info!("TCP Probe accepted from {peer}");
                        tokio::spawn(handle_tcp_probe(
                            stream,
                            peer,
                            pc_name_probe.clone(),
                            store_probe.clone(),
                            disc_probe.clone(),
                            tx_probe.clone(),
                        ));
                    }
                }
            }
            Err(e) => error!("Probe listener failed: {e}"),
        }
    });

    let udp_port = args.probe_port;
    let pc_name_udp = args.name.clone();
    let store_udp = device_store.clone();
    let conn_udp = is_connected.clone();
    let disc_udp = discovery_reg.clone();
    let tx_udp = databus_rx_tx.clone();
    tokio::spawn(async move {
        if let Err(e) = run_udp_lansdp_and_senseless(
            udp_port,
            pc_name_udp,
            store_udp,
            conn_udp,
            disc_udp,
            tx_udp,
        )
        .await
        {
            warn!("LanSdp UDP listener/beacon error: {e}");
        }
    });

    let store_ble = device_store.clone();
    let conn_ble = is_connected.clone();
    tokio::spawn(async move {
        ble_adv::run_ble_wakeup_advertiser(store_ble, conn_ble).await;
    });

    let listener = TcpListener::bind(("0.0.0.0", args.scp_port)).await?;
    info!("SCP LAN TCP listener bound on 0.0.0.0:{}", args.scp_port);
    info!("Scan the QR code above with ColorOS 17 O+ Connect (or Camera / Quick Connect)...");

    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(handle_scp_client(
            stream,
            args.name.clone(),
            shared_ksc.clone(),
            device_store.clone(),
        ));
    }
}
