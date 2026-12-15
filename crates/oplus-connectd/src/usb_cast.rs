//! USB ADB cast backend using `scrcpy-server` over TCP (`adb forward`), feeding raw H.264
//! Annex-B frames into `/tmp/oplus-cast-video-{cid}.sock` so the native GTK4 `oplus-connect-ui`
//! window renders USB casts identically to Wi-Fi WebRTC casts (with touch + key injection).

use anyhow::{anyhow, Result};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tracing::{info, warn};

const SCRCPY_SERVER_HOST_PATH: &str = "/usr/share/scrcpy/scrcpy-server";
const SCRCPY_SERVER_DEVICE_PATH: &str = "/data/local/tmp/scrcpy-server.jar";
const SCRCPY_VERSION: &str = "5.0.1";

#[derive(Debug, Clone)]
pub enum UsbCtrlCmd {
    Touch {
        action: u32,
        x: u32,
        y: u32,
        w: u16,
        h: u16,
    },
    Key {
        action: u32,
        keycode: u32,
        meta: u32,
    },
}

pub struct UsbCastSession {
    pub client_id: u32,
    ctrl_tx: mpsc::UnboundedSender<UsbCtrlCmd>,
    shutdown_tx: watch::Sender<bool>,
}

impl UsbCastSession {
    pub fn send_touch(&self, action: u32, x: u32, y: u32, w: u16, h: u16) {
        let _ = self.ctrl_tx.send(UsbCtrlCmd::Touch { action, x, y, w, h });
    }

    pub fn send_key(&self, action: u32, keycode: u32, meta: u32) {
        let _ = self.ctrl_tx.send(UsbCtrlCmd::Key { action, keycode, meta });
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn find_usb_adb_serial() -> Option<String> {
    let out = tokio::process::Command::new("adb")
        .arg("devices")
        .output()
        .await
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "device" && !parts[0].contains(':') {
            return Some(parts[0].to_string());
        }
    }
    None
}

async fn pick_free_local_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?.port())
}

fn encode_scrcpy_touch(action: u32, x: u32, y: u32, w: u16, h: u16) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0] = 2; // SC_CONTROL_MSG_TYPE_INJECT_TOUCH_EVENT
    buf[1] = (action & 0xff) as u8;
    // POINTER_ID_GENERIC_FINGER = -2i64
    buf[2..10].copy_from_slice(&(-2i64).to_be_bytes());
    buf[10..14].copy_from_slice(&(x as i32).to_be_bytes());
    buf[14..18].copy_from_slice(&(y as i32).to_be_bytes());
    buf[18..20].copy_from_slice(&w.to_be_bytes());
    buf[20..22].copy_from_slice(&h.to_be_bytes());
    let pressure: u16 = if action == 1 { 0x0000 } else { 0xffff };
    buf[22..24].copy_from_slice(&pressure.to_be_bytes());
    let action_btn: i32 = if action == 0 || action == 1 { 1 } else { 0 };
    let buttons: i32 = if action == 1 { 0 } else { 1 };
    buf[24..28].copy_from_slice(&action_btn.to_be_bytes());
    buf[28..32].copy_from_slice(&buttons.to_be_bytes());
    buf
}

fn encode_scrcpy_key(action: u32, keycode: u32, meta: u32) -> [u8; 14] {
    let mut buf = [0u8; 14];
    buf[0] = 0; // SC_CONTROL_MSG_TYPE_INJECT_KEYCODE
    buf[1] = (action & 0xff) as u8;
    buf[2..6].copy_from_slice(&(keycode as i32).to_be_bytes());
    buf[6..10].copy_from_slice(&0i32.to_be_bytes()); // repeat
    buf[10..14].copy_from_slice(&(meta as i32).to_be_bytes());
    buf
}

pub async fn start_usb_cast(client_id: u32, component: &str) -> Result<UsbCastSession> {
    if !Path::new(SCRCPY_SERVER_HOST_PATH).exists() {
        return Err(anyhow!("scrcpy-server not found at {SCRCPY_SERVER_HOST_PATH}"));
    }
    let serial = find_usb_adb_serial()
        .await
        .ok_or_else(|| anyhow!("No USB ADB device attached"))?;

    // Push scrcpy-server to device
    let push = tokio::process::Command::new("adb")
        .args(["-s", &serial, "push", SCRCPY_SERVER_HOST_PATH, SCRCPY_SERVER_DEVICE_PATH])
        .output()
        .await?;
    if !push.status.success() {
        return Err(anyhow!(
            "adb push scrcpy-server failed: {}",
            String::from_utf8_lossy(&push.stderr)
        ));
    }

    let scid = format!("{:08x}", rand::random::<u32>() & 0x7fff_ffff);
    let sock_name = format!("localabstract:scrcpy_{scid}");
    let fwd_port = pick_free_local_port().await?;

    let fwd = tokio::process::Command::new("adb")
        .args(["-s", &serial, "forward", &format!("tcp:{fwd_port}"), &sock_name])
        .output()
        .await?;
    if !fwd.status.success() {
        return Err(anyhow!(
            "adb forward failed: {}",
            String::from_utf8_lossy(&fwd.stderr)
        ));
    }

    let pkg_only = component.split('/').next().unwrap_or("").trim().to_string();
    let mut shell_cmd = format!(
        "CLASSPATH={SCRCPY_SERVER_DEVICE_PATH} app_process / com.genymobile.scrcpy.Server {SCRCPY_VERSION} \
         scid={scid} log_level=warn tunnel_forward=true audio=false control=true \
         video_codec=h264 max_fps=60 video_bit_rate=16000000 \
         send_device_meta=false send_codec_meta=false send_frame_meta=false send_dummy_byte=true"
    );
    if !pkg_only.is_empty() {
        shell_cmd.push_str(&format!(
            " new_display=1080x2400/420 start_app={pkg_only} vd_destroy_content=false"
        ));
    }

    info!("USB scrcpy-server starting (cid={client_id}, serial={serial}, port={fwd_port}, pkg={pkg_only:?})");
    let mut server_child = tokio::process::Command::new("adb")
        .args(["-s", &serial, "shell", &shell_cmd])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<UsbCtrlCmd>();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Notify shared scrcpy audio supervisor so PC/Phone/Both dropdown works seamlessly
    crate::cast_webrtc::notify_external_cast_started();

    let serial_cleanup = serial.clone();
    tokio::spawn(async move {
        struct AudioGuard;
        impl Drop for AudioGuard {
            fn drop(&mut self) {
                crate::cast_webrtc::notify_external_cast_stopped();
            }
        }
        let _audio_guard = AudioGuard;

        // 1. Connect video socket (retry until scrcpy-server binds its abstract socket and writes 1 dummy byte)
        let mut video_sock_opt: Option<TcpStream> = None;
        for _ in 0..40 {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", fwd_port)).await {
                let mut dummy = [0u8; 1];
                match tokio::time::timeout(std::time::Duration::from_millis(400), s.read_exact(&mut dummy)).await {
                    Ok(Ok(_)) => {
                        video_sock_opt = Some(s);
                        break;
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        let Some(mut video_sock) = video_sock_opt else {
            warn!("USB scrcpy-server (cid={client_id}) timed out waiting for video socket");
            let _ = server_child.kill().await;
            let _ = tokio::process::Command::new("adb")
                .args(["-s", &serial_cleanup, "forward", "--remove", &format!("tcp:{fwd_port}")])
                .output()
                .await;
            return;
        };
        let _ = video_sock.set_nodelay(true);

        // 2. Connect control socket
        let ctrl_sock = match TcpStream::connect(("127.0.0.1", fwd_port)).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                Some(s)
            }
            Err(e) => {
                warn!("USB scrcpy-server (cid={client_id}) control socket connect failed: {e}");
                None
            }
        };

        // 3. Read 16-byte scrcpy 5.0.1 stream header (`h264` + flags + width + height)
        let mut hdr16 = [0u8; 16];
        if let Err(e) = video_sock.read_exact(&mut hdr16).await {
            warn!("USB scrcpy-server (cid={client_id}) failed reading 16B header: {e}");
            let _ = server_child.kill().await;
            return;
        }
        let vid_w = u32::from_be_bytes([hdr16[8], hdr16[9], hdr16[10], hdr16[11]]);
        let vid_h = u32::from_be_bytes([hdr16[12], hdr16[13], hdr16[14], hdr16[15]]);
        info!("*** USB scrcpy-server CONNECTED (cid={client_id}, {vid_w}x{vid_h} H.264 Annex-B ready) ***");

        // 4. Bind `video_stream_sock(client_id)` and broadcast H.264 Annex-B NALs to GTK4 UI
        let (nal_tx, _) = broadcast::channel::<Vec<u8>>(512);
        let config_cache: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let last_idr: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let sock_path = crate::cast_webrtc::video_stream_sock(client_id);
        let _ = std::fs::remove_file(&sock_path);

        let mut stop_srv = shutdown_rx.clone();
        let nal_tx_srv = nal_tx.clone();
        let cfg_srv = config_cache.clone();
        let idr_srv = last_idr.clone();
        let sock_path_srv = sock_path.clone();
        tokio::spawn(async move {
            if let Ok(listener) = UnixListener::bind(&sock_path_srv) {
                info!("  USB H.264 video Unix socket listening on {sock_path_srv}");
                loop {
                    tokio::select! {
                        _ = stop_srv.changed() => break,
                        res = listener.accept() => {
                            if let Ok((mut sock, _)) = res {
                                let mut rx = nal_tx_srv.subscribe();
                                let cfg_c = cfg_srv.clone();
                                let idr_c = idr_srv.clone();
                                let mut stop_c = stop_srv.clone();
                                tokio::spawn(async move {
                                    // Replay SPS/PPS config + last IDR for instant first frame
                                    let cfgs = cfg_c.lock().await.clone();
                                    for c in cfgs {
                                        if sock.write_all(&c).await.is_err() {
                                            return;
                                        }
                                    }
                                    if let Some(idr) = idr_c.lock().await.clone() {
                                        if sock.write_all(&idr).await.is_err() {
                                            return;
                                        }
                                    }
                                    loop {
                                        tokio::select! {
                                            _ = stop_c.changed() => break,
                                            pkt = rx.recv() => {
                                                match pkt {
                                                    Ok(data) => {
                                                        if sock.write_all(&data).await.is_err() {
                                                            break;
                                                        }
                                                    }
                                                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                                    Err(broadcast::error::RecvError::Closed) => break,
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&sock_path_srv);
        });

        // 5. Spawn control writer task
        let mut stop_ctrl = shutdown_rx.clone();
        if let Some(mut cs) = ctrl_sock {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_ctrl.changed() => break,
                        cmd = ctrl_rx.recv() => {
                            let Some(cmd) = cmd else { break; };
                            match cmd {
                                UsbCtrlCmd::Touch { action, x, y, w, h } => {
                                    let wire = encode_scrcpy_touch(action, x, y, w, h);
                                    if cs.write_all(&wire).await.is_err() {
                                        break;
                                    }
                                }
                                UsbCtrlCmd::Key { action, keycode, meta } => {
                                    let wire = encode_scrcpy_key(action, keycode, meta);
                                    if cs.write_all(&wire).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        // 5b. Poll focused window for Android FLAG_SECURE so GTK4 UI shows the same privacy overlay on USB as on Wi-Fi
        let serial_priv = serial_cleanup.clone();
        let mut stop_priv = shutdown_rx.clone();
        let priv_flag_path = format!("/tmp/oplus-connect-privacy-{client_id}.flag");
        let _ = std::fs::write(&priv_flag_path, "0");
        tokio::spawn(async move {
            let mut last_sec = false;
            let script = "w=$(dumpsys window displays | grep 'mCurrentFocus=Window{' | tail -n 1 | sed 's/.*Window{\\([^ ]*\\).*/\\1/'); \
                          if [ -n \"$w\" ] && dumpsys window windows | grep -A 8 \"Window{$w \" | grep -Eq '(^|[[:space:]])SECURE([[:space:]]|$)'; then echo 1; else echo 0; fi";
            loop {
                tokio::select! {
                    _ = stop_priv.changed() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                        if let Ok(out) = tokio::process::Command::new("adb")
                            .args(["-s", &serial_priv, "shell", script])
                            .output()
                            .await
                        {
                            let is_sec = String::from_utf8_lossy(&out.stdout).trim() == "1";
                            if is_sec != last_sec {
                                last_sec = is_sec;
                                let _ = std::fs::write(&priv_flag_path, if is_sec { "1" } else { "0" });
                                info!("  USB privacy cover (cid={client_id}, FLAG_SECURE) -> {}", if is_sec { "SHOW" } else { "HIDE" });
                            }
                        }
                    }
                }
            }
            let _ = std::fs::write(&priv_flag_path, "0");
        });

        // 6. Stream raw H.264 Annex-B bytes from scrcpy-server directly to `/tmp/oplus-cast-video-{cid}.sock`
        let mut buf = vec![0u8; 65536];
        let mut pkt_count: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut init_buf: Vec<u8> = Vec::with_capacity(262144);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    info!("USB scrcpy-server (cid={client_id}) stopping cleanly");
                    break;
                }
                res = video_sock.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            info!("USB scrcpy-server (cid={client_id}) video stream ended");
                            break;
                        }
                        Ok(n) => {
                            let chunk = buf[..n].to_vec();
                            // Cache the initial ~256KB (contains SPS/PPS + first IDR) for late-connecting GTK4 UI
                            if init_buf.len() < 262144 {
                                let take = (262144 - init_buf.len()).min(n);
                                init_buf.extend_from_slice(&chunk[..take]);
                                *last_idr.lock().await = Some(init_buf.clone());
                            }
                            pkt_count += 1;
                            total_bytes += n as u64;
                            if pkt_count == 1 || pkt_count % 300 == 0 {
                                info!(
                                    "  USB H.264 RX (cid={client_id}): chunks={pkt_count}, bytes={total_bytes}, subscribers={}",
                                    nal_tx.receiver_count()
                                );
                            }
                            let _ = nal_tx.send(chunk);
                        }
                    }
                }
            }
        }

        let _ = server_child.kill().await;
        let _ = tokio::process::Command::new("adb")
            .args(["-s", &serial_cleanup, "forward", "--remove", &format!("tcp:{fwd_port}")])
            .output()
            .await;
        let _ = std::fs::remove_file(&sock_path);
    });

    Ok(UsbCastSession {
        client_id,
        ctrl_tx,
        shutdown_tx,
    })
}
