//! WebRTC media sink (Video H.264 -> `/tmp/oplus-connectd-video.sock` for native GUI,
//! Audio Opus -> PipeWire) and `ReverseControlTransfer` DataChannel for O+ Connect.

use anyhow::{anyhow, Result};
use bytes::Bytes;
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{info, warn};
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::{MediaEngine, MIME_TYPE_H264, MIME_TYPE_OPUS};
use webrtc::api::APIBuilder;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtp::codecs::h264::H264Packet;
use webrtc::rtp::packetizer::Depacketizer;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::{RTCPFeedback, RTCRtpTransceiverInit};
use webrtc::util::Marshal;

/// Unix domain socket streaming raw H.264 Annex-B NAL units for a specific `client_id`.
pub fn video_stream_sock(client_id: u32) -> String {
    if client_id == 0 {
        "/tmp/oplus-connectd-video.sock".to_string()
    } else {
        format!("/tmp/oplus-connectd-video-{client_id}.sock")
    }
}

/// Shared counter of native WebRTC Opus audio packets received during the current cast session.
static AUDIO_RTP_PKTS: AtomicU64 = AtomicU64::new(0);

/// Number of currently active video cast sessions (ref-counts the shared `scrcpy` ADB audio fallback
/// so opening/closing additional per-app cast windows never interrupts audio).
static ACTIVE_CAST_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Live audio output mode (`"pc"` | `"phone"` | `"both"`) controlled by Electron's audio dropdown.
static AUDIO_MODE_TX: OnceLock<watch::Sender<String>> = OnceLock::new();
static AUDIO_ACTIVE_TX: OnceLock<watch::Sender<usize>> = OnceLock::new();
static AUDIO_SUPERVISOR_STARTED: OnceLock<()> = OnceLock::new();

fn audio_mode_channel() -> &'static watch::Sender<String> {
    AUDIO_MODE_TX.get_or_init(|| watch::channel("pc".to_string()).0)
}

fn audio_active_channel() -> &'static watch::Sender<usize> {
    AUDIO_ACTIVE_TX.get_or_init(|| watch::channel(0usize).0)
}

/// Find a paired Bluetooth phone MAC that advertises `Audio Source` (`0000110a`),
/// preferring one whose name matches a paired O+ Connect device in `paired_devices.json`.
/// Queries BlueZ directly via `busctl` so active BLE Central scanning never breaks discovery.
async fn find_paired_bt_audio_source() -> Option<(String, String)> {
    let out = Command::new("busctl")
        .args(["tree", "--list", "org.bluez"])
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut candidates: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let p = line.trim();
        let Some(dev_id) = p.strip_prefix("/org/bluez/hci0/dev_") else {
            continue;
        };
        if dev_id.contains('/') || dev_id.len() != 17 {
            continue;
        }
        let paired_out = Command::new("busctl")
            .args(["get-property", "org.bluez", p, "org.bluez.Device1", "Paired"])
            .output()
            .await
            .ok();
        let is_paired = paired_out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("true"))
            .unwrap_or(false);
        if !is_paired {
            continue;
        }
        let uuids_out = Command::new("busctl")
            .args(["get-property", "org.bluez", p, "org.bluez.Device1", "UUIDs"])
            .output()
            .await
            .ok();
        let has_a2dp_src = uuids_out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().contains("0000110a"))
            .unwrap_or(false);
        if !has_a2dp_src {
            continue;
        }
        let name_out = Command::new("busctl")
            .args(["get-property", "org.bluez", p, "org.bluez.Device1", "Name"])
            .output()
            .await
            .ok();
        let name = name_out
            .as_ref()
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                s.trim()
                    .strip_prefix("s \"")
                    .and_then(|r| r.strip_suffix('"'))
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        let mac = dev_id.replace('_', ":");
        candidates.push((mac, name));
    }
    if candidates.is_empty() {
        return None;
    }
    // Prefer a candidate whose name matches a paired O+ Connect device
    if let Ok(home) = std::env::var("HOME") {
        let path = format!("{home}/.config/oplus-connect-linux/paired_devices.json");
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let raw_lc = raw.to_lowercase();
            if let Some(matched) = candidates
                .iter()
                .find(|(_, name)| !name.is_empty() && raw_lc.contains(&name.to_lowercase()))
            {
                return Some(matched.clone());
            }
        }
    }
    candidates.into_iter().next()
}

const BT_A2DP_SOURCE_UUID: &str = "0000110a-0000-1000-8000-00805f9b34fb";

fn bt_dev_dbus_path(mac: &str) -> String {
    format!("/org/bluez/hci0/dev_{}", mac.replace(':', "_"))
}

async fn is_bt_a2dp_connected(mac: &str) -> bool {
    let dev_prefix = format!("{}/", bt_dev_dbus_path(mac));
    let Ok(out) = Command::new("busctl")
        .args(["tree", "--list", "org.bluez"])
        .output()
        .await
    else {
        return false;
    };
    let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix(&dev_prefix)?;
            // Matches both PC-initiated (`/dev_MAC/sep*/fd*`) and phone-initiated (`/dev_MAC/fd*`)
            if rest.starts_with("fd") || (rest.starts_with("sep") && rest.contains("/fd")) {
                Some(line.to_string())
            } else {
                None
            }
        })
        .collect();
    for path in paths {
        if let Ok(prop) = Command::new("busctl")
            .args([
                "get-property",
                "org.bluez",
                &path,
                "org.bluez.MediaTransport1",
                "UUID",
            ])
            .output()
            .await
        {
            let txt = String::from_utf8_lossy(&prop.stdout);
            if txt.contains("0000110b") || txt.contains("0000110a") {
                return true;
            }
        }
    }
    false
}

async fn bt_connect_a2dp(mac: &str) -> bool {
    if is_bt_a2dp_connected(mac).await {
        return true;
    }
    let path = bt_dev_dbus_path(mac);
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if is_bt_a2dp_connected(mac).await {
                return true;
            }
        }
        let ok = Command::new("busctl")
            .args([
                "call",
                "org.bluez",
                &path,
                "org.bluez.Device1",
                "ConnectProfile",
                "s",
                BT_A2DP_SOURCE_UUID,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return true;
        }
        if is_bt_a2dp_connected(mac).await {
            return true;
        }
    }
    // Never fall back to `bluetoothctl connect` — that triggers HFP/SCO reconnect
    // storms (`Device or resource busy`) which destabilize A2DP audio.
    false
}

async fn bt_disconnect_a2dp(mac: &str) {
    if !is_bt_a2dp_connected(mac).await {
        return;
    }
    let path = bt_dev_dbus_path(mac);
    let _ = Command::new("busctl")
        .args([
            "call",
            "org.bluez",
            &path,
            "org.bluez.Device1",
            "DisconnectProfile",
            "s",
            BT_A2DP_SOURCE_UUID,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

fn is_wireless_adb(serial: &str) -> bool {
    serial.contains(':') || serial.contains("_adb-tls-")
}

/// Select an online ADB device serial, preferring wired USB over Wireless ADB
/// when both are attached simultaneously.
async fn pick_adb_serial() -> Option<String> {
    let out = Command::new("adb").arg("devices").output().await.ok()?;
    let mut wireless_fallback: Option<String> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        if state != "device" {
            continue;
        }
        if !is_wireless_adb(serial) {
            return Some(serial.to_string());
        }
        if wireless_fallback.is_none() {
            wireless_fallback = Some(serial.to_string());
        }
    }
    wireless_fallback
}

fn ensure_audio_supervisor() {
    AUDIO_SUPERVISOR_STARTED.get_or_init(|| {
        // Subscribe synchronously BEFORE spawning so receivers exist before any `send_replace`
        let mut active_rx = audio_active_channel().subscribe();
        let mut mode_rx = audio_mode_channel().subscribe();
        tokio::spawn(async move {
            loop {
                // Wait until at least one video cast session is active
                while *active_rx.borrow_and_update() == 0 {
                    if active_rx.changed().await.is_err() {
                        return;
                    }
                }
                // Give native WebRTC Opus audio a full 2 seconds to deliver packets first
                // (even if a second cast window opens during the grace window).
                let grace_deadline =
                    tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    if *active_rx.borrow() == 0 || AUDIO_RTP_PKTS.load(Ordering::Relaxed) > 0 {
                        break;
                    }
                    let now = tokio::time::Instant::now();
                    if now >= grace_deadline {
                        break;
                    }
                    tokio::select! {
                        res = active_rx.changed() => {
                            if res.is_err() { return; }
                        }
                        _ = tokio::time::sleep_until(grace_deadline) => {
                            break;
                        }
                    }
                }
                if *active_rx.borrow() == 0 || AUDIO_RTP_PKTS.load(Ordering::Relaxed) > 0 {
                    continue;
                }
                let serial = pick_adb_serial().await;
                let Some(serial) = serial else {
                    // ADB-free wireless fallback: route audio via Bluetooth A2DP Sink (PipeWire 0000110b)
                    if let Some((mac, name)) = find_paired_bt_audio_source().await {
                        info!("  No ADB device — using Bluetooth A2DP Sink fallback with {name} ({mac})");
                        let mut a2dp_active = false;
                        while *active_rx.borrow() > 0 {
                            let mode = mode_rx.borrow_and_update().clone();
                            if mode == "phone" {
                                if a2dp_active || is_bt_a2dp_connected(&mac).await {
                                    bt_disconnect_a2dp(&mac).await;
                                    a2dp_active = false;
                                    info!("  Bluetooth A2DP Sink paused (mode=phone, disconnected A2DP on {mac})");
                                }
                            } else if !a2dp_active {
                                if bt_connect_a2dp(&mac).await {
                                    a2dp_active = true;
                                    info!("  *** Bluetooth A2DP Sink active ({name} / {mac}, mode={mode}) ***");
                                } else {
                                    warn!("  Bluetooth A2DP connect to {name} ({mac}) failed — ensure Bluetooth is ON on phone");
                                }
                            }
                            tokio::select! {
                                res = active_rx.changed() => { if res.is_err() { return; } }
                                res = mode_rx.changed() => { if res.is_err() { return; } }
                            }
                        }
                        if a2dp_active || is_bt_a2dp_connected(&mac).await {
                            bt_disconnect_a2dp(&mac).await;
                            info!("  Stopped Bluetooth A2DP Sink fallback (all casts ended, disconnected A2DP on {mac})");
                        }
                    } else {
                        info!("  WebRTC native audio inactive, no ADB device, and no paired Bluetooth phone (Audio Source 0000110a) — pair phone in Bluetooth settings for ADB-free wireless audio");
                        while *active_rx.borrow_and_update() > 0 {
                            if active_rx.changed().await.is_err() { return; }
                        }
                    }
                    continue;
                };
                // Prevent BT A2DP + scrcpy dual-path collision if phone A2DP is currently connected.
                if let Some((mac, name)) = find_paired_bt_audio_source().await {
                    if is_bt_a2dp_connected(&mac).await {
                        bt_disconnect_a2dp(&mac).await;
                        info!("  Disconnected Bluetooth A2DP Sink on {name} ({mac}) before starting scrcpy ADB audio");
                    }
                }
                let wireless = is_wireless_adb(&serial);
                let (audio_buf, out_buf) = if wireless { ("40", "10") } else { ("20", "8") };
                info!(
                    "  WebRTC native audio inactive — starting shared scrcpy ADB audio supervisor on {serial} (transport={}, buf={audio_buf}ms/{out_buf}ms)",
                    if wireless { "wireless" } else { "usb" }
                );
                while *active_rx.borrow() > 0 {
                    let mode = mode_rx.borrow_and_update().clone();
                    if mode == "phone" {
                        info!("  scrcpy ADB audio fallback paused (mode=phone)");
                        tokio::select! {
                            res = active_rx.changed() => { if res.is_err() { return; } }
                            res = mode_rx.changed() => { if res.is_err() { return; } }
                        }
                        continue;
                    }
                    let audio_buf_arg = format!("--audio-buffer={audio_buf}");
                    let out_buf_arg = format!("--audio-output-buffer={out_buf}");
                    let mut args = vec![
                        "-s",
                        serial.as_str(),
                        "--no-video",
                        "--no-window",
                        "--audio-codec=raw",
                        audio_buf_arg.as_str(),
                        out_buf_arg.as_str(),
                    ];
                    if mode == "both" {
                        args.push("--audio-source=playback");
                        args.push("--audio-dup");
                    } else {
                        args.push("--audio-source=output");
                    }
                    match Command::new("scrcpy")
                        .args(&args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true)
                        .spawn()
                    {
                        Ok(mut child) => {
                            // Always drain stderr so scrcpy can never block on a full 64KiB pipe buffer.
                            if let Some(stderr) = child.stderr.take() {
                                tokio::spawn(async move {
                                    let mut lines = BufReader::new(stderr).lines();
                                    let mut logged = 0usize;
                                    while let Ok(Some(line)) = lines.next_line().await {
                                        if logged < 20
                                            && (line.contains("WARN")
                                                || line.contains("ERROR")
                                                || line.contains("underflow")
                                                || line.contains("buffer"))
                                        {
                                            warn!("  [scrcpy-audio] {line}");
                                            logged += 1;
                                        }
                                    }
                                });
                            }
                            info!(
                                "  *** scrcpy ADB audio fallback active (pid={:?}, serial={serial}, mode={mode}, buf={audio_buf}ms/{out_buf}ms) ***",
                                child.id()
                            );
                            loop {
                                tokio::select! {
                                    res = active_rx.changed() => {
                                        if res.is_err() || *active_rx.borrow() == 0 {
                                            let _ = child.kill().await;
                                            let _ = child.wait().await;
                                            info!("  Stopped scrcpy ADB audio fallback (all casts ended)");
                                            break;
                                        }
                                        // Count changed but still > 0: keep scrcpy running uninterrupted!
                                    }
                                    res = mode_rx.changed() => {
                                        let _ = child.kill().await;
                                        let _ = child.wait().await;
                                        if res.is_err() { return; }
                                        break;
                                    }
                                    status = child.wait() => {
                                        warn!("  scrcpy ADB audio fallback exited early (mode={mode}): {status:?}");
                                        tokio::select! {
                                            res = active_rx.changed() => { if res.is_err() { return; } }
                                            res = mode_rx.changed() => { if res.is_err() { return; } }
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            warn!("  scrcpy ADB audio fallback failed to spawn: {e}");
                            while *active_rx.borrow_and_update() > 0 {
                                if active_rx.changed().await.is_err() { return; }
                            }
                        }
                    }
                }
            }
        });
    });
}

/// Current resolution preset `(width, height, fps)` controlled by Electron's Resolution dropdown.
static QUALITY_PRESET_TX: OnceLock<watch::Sender<(u32, u32, u32)>> = OnceLock::new();

fn quality_preset_channel() -> &'static watch::Sender<(u32, u32, u32)> {
    QUALITY_PRESET_TX.get_or_init(|| watch::channel((1080u32, 2400u32, 60u32)).0)
}

/// Update the active cast resolution preset (`"auto"`, `"smooth"`, `"hd"`, `"uhd"`).
/// ColorOS `HeyCast.apk` (`PCVideoFormats`) maps requested width to native screen scale:
///   - `720`  -> 0.50x physical width (Smooth)
///   - `1080` -> 0.75x physical width (HD / Auto)
///   - `1440` -> 1.00x physical width (UHD — full native 1220x2712 on Turbo 3)
pub fn set_image_quality(q: &str) {
    let ql = q.trim().to_lowercase();
    let preset = if ql == "720" || ql == "1" || ql.contains("smooth") || ql.contains("fluen") || ql.contains("low") {
        (720, 1600, 60)
    } else if ql == "1080" || ql == "2" || ql == "hd" || ql.contains("medium") || ql.contains("standard") {
        (1080, 2400, 60)
    } else if ql == "1440" || ql == "3" || ql.contains("uhd") || ql.contains("super") || ql.contains("high") || ql.contains("ultra") {
        (1440, 3200, 60)
    } else {
        (1080, 2400, 60)
    };
    let _ = quality_preset_channel().send_replace(preset);
    info!("  Cast image quality set -> {q:?} ({}x{} @ {}fps)", preset.0, preset.1, preset.2);
}

/// Notify the shared scrcpy audio supervisor that an external (e.g. USB scrcpy-server) cast started.
pub fn notify_external_cast_started() {
    ensure_audio_supervisor();
    let prev = ACTIVE_CAST_COUNT.fetch_add(1, Ordering::SeqCst);
    let _ = audio_active_channel().send_replace(prev + 1);
}

/// Notify the shared scrcpy audio supervisor that an external (e.g. USB scrcpy-server) cast stopped.
pub fn notify_external_cast_stopped() {
    let left = ACTIVE_CAST_COUNT
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(v.saturating_sub(1)))
        .map(|v| v.saturating_sub(1))
        .unwrap_or(0);
    let _ = audio_active_channel().send_replace(left);
}

const AUDIO_MODE_FLAG_PATH: &str = "/tmp/oplus-connect-audio-mode.flag";
const PHONE_LOCK_FLAG_PATH: &str = "/tmp/oplus-connect-phone-lock.flag";

static PHONE_SCREEN_OFF_OR_LOCKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PHONE_LOCK_COVER_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Update tracked phone screen/lock state from DataSync `15001` or `Oplus_Cast` `SyncLockStatus`.
pub fn set_phone_lock_state(state: &str) {
    let effective = match state {
        "lock_cover" => {
            PHONE_LOCK_COVER_ACTIVE.store(true, Ordering::Relaxed);
            "lock_cover"
        }
        "unlocked" => {
            PHONE_LOCK_COVER_ACTIVE.store(false, Ordering::Relaxed);
            "unlocked"
        }
        other => {
            if PHONE_LOCK_COVER_ACTIVE.load(Ordering::Relaxed) {
                "lock_cover"
            } else {
                other
            }
        }
    };
    let off_or_locked = matches!(effective, "off" | "locked" | "lock_cover");
    PHONE_SCREEN_OFF_OR_LOCKED.store(off_or_locked, Ordering::Relaxed);
    let _ = std::fs::write(PHONE_LOCK_FLAG_PATH, effective);
}

pub fn is_phone_screen_off_or_locked() -> bool {
    PHONE_SCREEN_OFF_OR_LOCKED.load(Ordering::Relaxed)
}

/// Return the ColorOS `Oplus_Cast` `pc_vdc_audio_event` value for the current audio mode.
pub fn current_audio_output_path() -> &'static str {
    match audio_mode_channel().borrow().as_str() {
        "phone" => "phone_audio_output",
        "both" => "both_audio_output",
        _ => "pc_audio_output",
    }
}

/// Update the active cast audio output mode (`"pc"`, `"phone"`, or `"both"`).
pub fn set_audio_output_mode(mode: &str) {
    let norm = match mode.trim() {
        "phone" => "phone",
        "both" => "both",
        _ => "pc",
    };
    let _ = audio_mode_channel().send_replace(norm.to_string());
    let _ = std::fs::write(AUDIO_MODE_FLAG_PATH, norm);
    info!("  Cast audio output mode set -> {norm}");
}

/// Outbound encrypted signaling message `(cmd, full_json_string, encrypt)` sent to the phone over Odmf TCP.
pub type OdmfTx = mpsc::UnboundedSender<(String, String, bool)>;

/// Prepend the 6-byte O+ Connect UIBC header (`0x81 0x03 0x01 0x07 len_hi len_lo`) expected by
/// `com.oplus.cast`'s `RemoteDataHandler` (`bytes[0] == 0x81 -> "UIBC"`) and `MacUibcPolicy`
/// (`hdr_len = bytes[2] = 1`, `eventType = bytes[hdr_len + 5] = bytes[6]`, body at `bytes[7..]`),
/// and append the trailing 8-byte big-endian UTC millisecond timestamp (`inputTime`).
pub fn wrap_reverse_control_packet(payload: &[u8]) -> Vec<u8> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let total_uibc_len = (6 + payload.len()) as u16;
    let mut out = Vec::with_capacity(6 + payload.len() + 8);
    out.push(0x81);
    out.push(0x03);
    out.push(0x01); // header_len = 1 -> MacUibcPolicy reads eventType at bytes[1 + 5] = bytes[6]
    out.push(0x07);
    out.extend_from_slice(&total_uibc_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&now_ms.to_be_bytes());
    out
}

/// Encode a multi-finger touch event (`action`: `0`=DOWN, `1`=UP, `2`=MOVE,
/// `(idx<<8)|5`=POINTER_DOWN, `(idx<<8)|6`=POINTER_UP) in phone pixel coordinates.
/// Matches `com.oplus.cast` `MacUibcPolicy` (`Ls2/a;->s`) exact layout:
/// `type=2(1B) || action(4B BE) || pointer_count(1B) || [id(4B) || x(4B) || y(4B) || pressure(2B)]*N || screen_w(2B) || screen_h(2B) || device_id(4B)`.
pub fn encode_multitouch_event(
    action: u32,
    pointers: &[(u32, u32, u32)],
    screen_w: u16,
    screen_h: u16,
    client_id: u32,
) -> Vec<u8> {
    let count = pointers.len().min(10);
    let mut p = Vec::with_capacity(14 + count * 14);
    p.push(2u8); // bytes[6]: event_type = Touch (2)
    p.extend_from_slice(&action.to_be_bytes()); // offset+0: action
    p.push(count as u8); // offset+4: pointer_count
    for &(id, x, y) in pointers.iter().take(count) {
        p.extend_from_slice(&id.to_be_bytes()); // pointer_id
        p.extend_from_slice(&x.to_be_bytes()); // x
        p.extend_from_slice(&y.to_be_bytes()); // y
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // pressure / padding
    }
    p.extend_from_slice(&screen_w.to_be_bytes()); // len-8: screen width
    p.extend_from_slice(&screen_h.to_be_bytes()); // len-6: screen height
    p.extend_from_slice(&client_id.to_be_bytes()); // len-4: deviceId
    wrap_reverse_control_packet(&p)
}

/// Encode a single-finger touch event (`action`: `0`=DOWN, `1`=UP, `2`=MOVE) in phone pixel coordinates.
pub fn encode_touch_event(
    action: u32,
    x: u32,
    y: u32,
    screen_w: u16,
    screen_h: u16,
    client_id: u32,
) -> Vec<u8> {
    encode_multitouch_event(action, &[(0, x, y)], screen_w, screen_h, client_id)
}

/// Encode an Android KeyEvent (`action`: `0`=DOWN, `1`=UP; `keycode`: `4`=BACK, `3`=HOME, `29..=54`=A..Z, etc.).
/// Matches `com.oplus.cast` `MacUibcPolicy` (`Ls2/a;->q`) exact layout:
/// `type=0(1B) || action(1B) || keycode(4B BE) || metaState(4B BE) || deviceId(4B BE)`.
pub fn encode_key_event(action: u32, keycode: u32, meta_state: u32, client_id: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(14);
    p.push(0u8); // bytes[6]: event_type = Key (0)
    p.push(action as u8); // offset+0: action (0=DOWN, 1=UP)
    p.extend_from_slice(&keycode.to_be_bytes()); // offset+1: keycode
    p.extend_from_slice(&meta_state.to_be_bytes()); // offset+5: metaState
    p.extend_from_slice(&client_id.to_be_bytes()); // offset+9: deviceId
    wrap_reverse_control_packet(&p)
}

pub struct OdmfWebRtcSession {
    pub pc: Arc<RTCPeerConnection>,
    pub data_channel: Option<Arc<RTCDataChannel>>,
    pub is_audio: bool,
}

impl OdmfWebRtcSession {
    /// Create a WebRTC PeerConnection as the Odmf Sink (offerer), attach video/audio pipelines,
    /// create the SDP Offer, and emit `offer` + trickle `candidate` messages over `odmf_tx`.
    pub async fn start(
        is_audio: bool,
        client_id: u32,
        odmf_tx: OdmfTx,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut m = MediaEngine::default();
        if is_audio {
            m.register_codec(
                RTCRtpCodecParameters {
                    capability: RTCRtpCodecCapability {
                        mime_type: MIME_TYPE_OPUS.to_owned(),
                        clock_rate: 48000,
                        channels: 2,
                        sdp_fmtp_line: "minptime=10;useinbandfec=0".to_owned(),
                        rtcp_feedback: vec![],
                    },
                    payload_type: 111,
                    ..Default::default()
                },
                RTPCodecType::Audio,
            )?;
        } else {
            m.register_codec(
                RTCRtpCodecParameters {
                    capability: RTCRtpCodecCapability {
                        mime_type: MIME_TYPE_H264.to_owned(),
                        clock_rate: 90000,
                        channels: 0,
                        sdp_fmtp_line:
                            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
                                .to_owned(),
                        rtcp_feedback: vec![
                            RTCPFeedback {
                                typ: "nack".to_owned(),
                                parameter: "".to_owned(),
                            },
                            RTCPFeedback {
                                typ: "nack".to_owned(),
                                parameter: "pli".to_owned(),
                            },
                            RTCPFeedback {
                                typ: "ccm".to_owned(),
                                parameter: "fir".to_owned(),
                            },
                        ],
                    },
                    payload_type: 96,
                    ..Default::default()
                },
                RTPCodecType::Video,
            )?;
        }

        let mut registry = Registry::new();
        registry = register_default_interceptors(registry, &mut m)?;

        let api = APIBuilder::new()
            .with_media_engine(m)
            .with_interceptor_registry(registry)
            .build();

        let config = RTCConfiguration::default();
        let pc = Arc::new(api.new_peer_connection(config).await?);

        let kind = if is_audio {
            RTPCodecType::Audio
        } else {
            RTPCodecType::Video
        };
        pc.add_transceiver_from_kind(
            kind,
            Some(RTCRtpTransceiverInit {
                direction: if is_audio {
                    RTCRtpTransceiverDirection::Sendrecv
                } else {
                    RTCRtpTransceiverDirection::Recvonly
                },
                send_encodings: vec![],
            }),
        )
        .await?;

        let dc = pc.create_data_channel("OdmfDataChannel", None).await?;
        let dc_wake = Arc::downgrade(&dc);
        dc.on_open(Box::new(move || {
            info!("  *** WEBRTC `OdmfDataChannel` OPEN! (audio={is_audio}) ***");
            if !is_audio && (client_id == 0 || is_phone_screen_off_or_locked()) {
                if let Some(ch) = dc_wake.upgrade() {
                    let cid = client_id.max(0) as u32;
                    tokio::spawn(async move {
                        // Official macOS `MainScreen::sendUnlockLightSrceen` -> `handleKeyLightenEvent` (0x152=338)
                        // followed by Android `KEYCODE_WAKEUP` (224) over native O+ Connect ReverseControl.
                        // Both are safe no-ops if the phone is already awake.
                        info!("  <- Auto-wake: TX native ReverseControl lighten/wakeup (cid={cid}, kc=338+224)");
                        for kc in [338u32, 224u32] {
                            let _ = ch.send(&bytes::Bytes::from(encode_key_event(0, kc, 0, cid))).await;
                            let _ = ch.send(&bytes::Bytes::from(encode_key_event(1, kc, 0, cid))).await;
                        }
                    });
                }
            }
            Box::pin(async {})
        }));
        dc.on_message(Box::new(move |msg| {
            let preview: String = String::from_utf8_lossy(&msg.data).chars().take(200).collect();
            info!(
                "  -> WebRTC OdmfDataChannel RX (audio={is_audio}, {}B, str={}): {preview}",
                msg.data.len(),
                msg.is_string
            );
            Box::pin(async {})
        }));
        let data_channel = Some(dc);

        if !is_audio {
            ensure_audio_supervisor();
            let prev = ACTIVE_CAST_COUNT.fetch_add(1, Ordering::SeqCst);
            if prev == 0 {
                AUDIO_RTP_PKTS.store(0, Ordering::Relaxed);
            }
            let _ = audio_active_channel().send_replace(prev + 1);
            let mut stop_dec = shutdown_rx.clone();
            tokio::spawn(async move {
                let _ = stop_dec.changed().await;
                let left = ACTIVE_CAST_COUNT
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(v.saturating_sub(1)))
                    .map(|v| v.saturating_sub(1))
                    .unwrap_or(0);
                let _ = audio_active_channel().send_replace(left);
            });
        }
        let pc_for_state = Arc::downgrade(&pc);
        pc.on_peer_connection_state_change(Box::new(move |s: RTCPeerConnectionState| {
            info!("  WebRTC (cid={client_id}, audio={is_audio}) state -> {s}");
            if is_audio && s == RTCPeerConnectionState::Connected {
                let pc_weak = pc_for_state.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if let Some(pc_s) = pc_weak.upgrade() {
                        let report = pc_s.get_stats().await;
                        for (id, stat) in &report.reports {
                            let dbg = format!("{stat:?}");
                            if dbg.contains("bytes_received") || dbg.contains("packets_received") {
                                info!("  WebRTC (audio=true) STAT [{id}]: {}", &dbg[..dbg.len().min(300)]);
                            }
                        }
                    }
                });
            }
            Box::pin(async {})
        }));

        let tx_ice = odmf_tx.clone();
        pc.on_ice_candidate(Box::new(move |cand| {
            let tx = tx_ice.clone();
            Box::pin(async move {
                if let Some(c) = cand {
                    if let Ok(init) = c.to_json() {
                        let inner = json!({
                            "type": "candidate",
                            "id": init.sdp_mid.unwrap_or_else(|| "0".to_string()),
                            "label": init.sdp_mline_index.unwrap_or(0),
                            "candidate": init.candidate,
                        })
                        .to_string();
                        let outer = json!({
                            "cmd": "send",
                            "msg": inner,
                        })
                        .to_string();
                        let _ = tx.send(("send".to_string(), outer, true));
                    }
                }
            })
        }));

        let pc_weak = Arc::downgrade(&pc);
        let shutdown_for_track = shutdown_rx.clone();
        pc.on_track(Box::new(move |track, _receiver, _transceiver| {
            let pc_w = pc_weak.clone();
            let mut stop_rx = shutdown_for_track.clone();
            Box::pin(async move {
                let codec = track.codec();
                let mime = codec.capability.mime_type.clone();
                let ssrc = track.ssrc();
                info!(
                    "  *** WEBRTC TRACK RECEIVED! *** (audio={is_audio}, mime={mime}, pt={}, ssrc={ssrc})",
                    codec.payload_type
                );

                if !is_audio && mime.to_lowercase().contains("h264") {
                    // Broadcast raw H.264 Annex-B NAL units to connected native GTK4 UI clients
                    let (nal_tx, _) = broadcast::channel::<Vec<u8>>(512);
                    let nal_tx_srv = nal_tx.clone();
                    let pc_pli = pc_w.clone();
                    let mut stop_srv = stop_rx.clone();

                    // Bind per-window Unix video stream socket for `oplus-connect-ui`
                    let sock_path = video_stream_sock(client_id);
                    let _ = std::fs::remove_file(&sock_path);
                    if let Ok(listener) = UnixListener::bind(&sock_path) {
                        info!("  H.264 video stream socket ready on {sock_path}");
                        let sock_cleanup = sock_path.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = stop_srv.changed() => break,
                                    acc = listener.accept() => {
                                        if let Ok((mut sock, _)) = acc {
                                            info!("  Native UI client attached to {sock_cleanup} — requesting IDR keyframe");
                                            if let Some(pc_s) = pc_pli.upgrade() {
                                                let _ = pc_s.write_rtcp(&[Box::new(PictureLossIndication {
                                                    sender_ssrc: 0,
                                                    media_ssrc: ssrc,
                                                })]).await;
                                            }
                                            let mut rx = nal_tx_srv.subscribe();
                                            let mut stop_c = stop_srv.clone();
                                            let pc_lag = pc_pli.clone();
                                            tokio::spawn(async move {
                                                loop {
                                                    tokio::select! {
                                                        _ = stop_c.changed() => break,
                                                        pkt = rx.recv() => {
                                                            match pkt {
                                                                Ok(nal) => {
                                                                    if sock.write_all(&nal).await.is_err() {
                                                                        break;
                                                                    }
                                                                }
                                                                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                                                    warn!("  Video UI lagged by {skipped} NALs — requesting IDR PLI");
                                                                    if let Some(pc_s) = pc_lag.upgrade() {
                                                                        let _ = pc_s.write_rtcp(&[Box::new(PictureLossIndication {
                                                                            sender_ssrc: 0,
                                                                            media_ssrc: ssrc,
                                                                        })]).await;
                                                                    }
                                                                    continue;
                                                                }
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
                            let _ = std::fs::remove_file(&sock_cleanup);
                        });
                    }

                    // Request initial IDR keyframes
                    if let Some(pc_strong) = pc_w.upgrade() {
                        tokio::spawn(async move {
                            for delay_ms in [100u64, 500, 1200] {
                                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                                let _ = pc_strong
                                    .write_rtcp(&[Box::new(PictureLossIndication {
                                        sender_ssrc: 0,
                                        media_ssrc: ssrc,
                                    })])
                                    .await;
                            }
                        });
                    }

                    let mut depkt = H264Packet::default();
                    let mut pkt_count: u64 = 0;
                    let mut total_bytes: u64 = 0;
                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                info!("  WebRTC H.264 track stopped cleanly");
                                break;
                            }
                            res = track.read_rtp() => {
                                match res {
                                    Ok((rtp_pkt, _)) => {
                                        if let Ok(nal) = depkt.depacketize(&rtp_pkt.payload) {
                                            if !nal.is_empty() {
                                                pkt_count += 1;
                                                total_bytes += nal.len() as u64;
                                                if pkt_count == 1 || pkt_count % 300 == 0 {
                                                    info!(
                                                        "  WebRTC H.264 RX: pkts={pkt_count}, bytes={total_bytes}, subscribers={}",
                                                        nal_tx.receiver_count()
                                                    );
                                                }
                                                // Append H.264 Annex-B Access Unit Delimiter (AUD) on RTP marker
                                                // so `h264parse` flushes the completed frame immediately with 0-frame stall.
                                                let out = if rtp_pkt.header.marker {
                                                    let mut v = Vec::with_capacity(nal.len() + 6);
                                                    v.extend_from_slice(&nal);
                                                    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0x10]);
                                                    v
                                                } else {
                                                    nal.to_vec()
                                                };
                                                let _ = nal_tx.send(out);
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                } else if is_audio && mime.to_lowercase().contains("opus") {
                    let pt = codec.payload_type;
                    let caps = format!(
                        "application/x-rtp,media=audio,encoding-name=OPUS,clock-rate=48000,payload={pt}"
                    );
                    let mut child = match Command::new("gst-launch-1.0")
                        .args([
                            "-q",
                            "fdsrc",
                            "!",
                            "rtpstreamdepay",
                            "!",
                            &caps,
                            "!",
                            "rtpopusdepay",
                            "!",
                            "opusdec",
                            "!",
                            "pipewiresink",
                            "sync=false",
                        ])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        Ok(c) => c,
                        Err(e) => {
                            warn!("Failed to spawn gst-launch-1.0 PipeWire audio sink: {e}");
                            return;
                        }
                    };
                    let mut stdin = match child.stdin.take() {
                        Some(s) => s,
                        None => return,
                    };
                    let mut pkt_count: u64 = 0;
                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => break,
                            res = track.read_rtp() => {
                                match res {
                                    Ok((rtp_pkt, _)) => {
                                        if let Ok(raw_rtp) = rtp_pkt.marshal() {
                                            if let Ok(len) = u16::try_from(raw_rtp.len()) {
                                                pkt_count += 1;
                                                AUDIO_RTP_PKTS.fetch_add(1, Ordering::Relaxed);
                                                if pkt_count == 1 || pkt_count % 500 == 0 {
                                                    info!("  *** WebRTC Opus AUDIO RX -> PipeWire *** pkts={pkt_count}");
                                                }
                                                if stdin.write_all(&len.to_be_bytes()).await.is_err()
                                                    || stdin.write_all(&raw_rtp).await.is_err()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    let _ = child.kill().await;
                } else {
                    warn!("  WebRTC unsupported track mime={mime} (audio={is_audio}) — draining");
                    while track.read_rtp().await.is_ok() {}
                }
            })
        }));

        // Close PeerConnection automatically on shutdown signal
        let pc_shutdown = pc.clone();
        let mut shutdown_pc = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = shutdown_pc.changed().await;
            let _ = pc_shutdown.close().await;
        });

        // On video channel, send SET_PARAMETER via customBroadcast + subscribe to live RECONFIG resolution changes.
        // Secondary app-cast windows (`client_id > 0`) are displayed as compact floating windows (~408x950),
        // so capping their requested scale to 720 (0.50x = 610x1356) keeps them 1.5x sharper than 1:1
        // while cutting phone encode, Wi-Fi bitrate, VA-API decode, and CPU/GPU load by ~4x in multi-window cast.
        if !is_audio {
            let (raw_w, raw_h, init_fps) = *quality_preset_channel().borrow();
            let (init_w, init_h) = if client_id > 0 && raw_w > 720 {
                (720u32, 1600u32)
            } else {
                (raw_w, raw_h)
            };
            let cb_msg = json!({
                "cmd": "customBroadcast",
                "data": {
                    "COMMAND": "SET_PARAMETER",
                    "width": init_w,
                    "height": init_h,
                    "fps": init_fps,
                    "rotatesWithContent": true,
                    "foldRotatesWithContent": true,
                },
            })
            .to_string();
            let _ = odmf_tx.send(("customBroadcast".to_string(), cb_msg, true));

            let mut q_rx = quality_preset_channel().subscribe();
            let mut active_rx = audio_active_channel().subscribe();
            let tx_q = odmf_tx.clone();
            let mut stop_q = shutdown_rx.clone();
            let mut last_sent = (init_w, init_h, init_fps);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_q.changed() => break,
                        res = q_rx.changed() => {
                            if res.is_err() { break; }
                        }
                        res = active_rx.changed() => {
                            if res.is_err() { break; }
                        }
                    }
                    let (raw_w, raw_h, fps) = *q_rx.borrow_and_update();
                    let active_cnt = *active_rx.borrow_and_update();
                    let (w, h) = if (active_cnt >= 2 || client_id > 0) && raw_w > 720 {
                        (720u32, 1600u32)
                    } else {
                        (raw_w, raw_h)
                    };
                    if (w, h, fps) == last_sent {
                        continue;
                    }
                    last_sent = (w, h, fps);
                    let reconfig = json!({
                        "cmd": "customBroadcast",
                        "data": {
                            "COMMAND": "RECONFIG",
                            "width": w,
                            "height": h,
                            "fps": fps,
                        },
                    })
                    .to_string();
                    info!("  <- ODMF TX RECONFIG (cid={client_id}, active={active_cnt}): {w}x{h} @ {fps}fps");
                    let _ = tx_q.send(("customBroadcast".to_string(), reconfig, true));
                }
            });
        }

        // Create SDP Offer and send via encrypted `send`
        let offer = pc.create_offer(None).await?;
        pc.set_local_description(offer.clone()).await?;
        let offer_inner = json!({
            "type": "offer",
            "sdp": offer.sdp,
        })
        .to_string();
        let offer_outer = json!({
            "cmd": "send",
            "msg": offer_inner,
        })
        .to_string();
        let _ = odmf_tx.send(("send".to_string(), offer_outer, true));
        info!("  <- WebRTC (audio={is_audio}) queued SDP Offer ({}B)", offer.sdp.len());

        Ok(Self {
            pc,
            data_channel,
            is_audio,
        })
    }

    /// Send a binary `ReverseControlTransfer` packet over the `WEBRTC_CONNECT` DataChannel.
    pub async fn send_reverse_control(&self, bytes: Vec<u8>) -> Result<()> {
        if let Some(ref dc) = self.data_channel {
            dc.send(&Bytes::from(bytes)).await?;
            Ok(())
        } else {
            Err(anyhow!("no DataChannel on this WebRTC session"))
        }
    }

    /// Handle an incoming signaling `send` message (`answer` or `candidate`) from the phone.
    pub async fn handle_signaling_msg(&self, msg_val: &Value) -> Result<()> {
        let parsed: Value = match msg_val {
            Value::String(s) => serde_json::from_str(s)?,
            obj @ Value::Object(_) => obj.clone(),
            _ => return Err(anyhow!("unexpected signaling msg value: {msg_val}")),
        };
        let kind = parsed.get("type").and_then(|x| x.as_str()).unwrap_or("");
        match kind {
            "answer" => {
                let sdp = parsed
                    .get("sdp")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| anyhow!("missing sdp in answer"))?;
                if self.is_audio {
                    info!("  -> WebRTC (audio=true) FULL SDP Answer:\n{sdp}");
                } else {
                    info!("  -> WebRTC (audio=false) applying remote SDP Answer ({}B)", sdp.len());
                }
                let desc = RTCSessionDescription::answer(sdp.to_string())?;
                self.pc.set_remote_description(desc).await?;
            }
            "candidate" => {
                let cand = parsed
                    .get("candidate")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let sdp_mid = parsed.get("id").and_then(|x| x.as_str()).map(String::from);
                let sdp_mline_index = parsed
                    .get("label")
                    .and_then(|x| x.as_u64())
                    .map(|n| n as u16);
                if !cand.is_empty() {
                    self.pc
                        .add_ice_candidate(RTCIceCandidateInit {
                            candidate: cand,
                            sdp_mid,
                            sdp_mline_index,
                            username_fragment: None,
                        })
                        .await?;
                }
            }
            other => {
                info!("  -> WebRTC (audio={}) ignoring signaling type={other:?}", self.is_audio);
            }
        }
        Ok(())
    }

    pub async fn close(&self) {
        let _ = self.pc.close().await;
    }
}
