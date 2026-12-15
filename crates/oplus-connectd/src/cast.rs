//! O+ Connect Screen Mirroring & App Cast (`Oplus_Cast` DataBus + `Odmf` Signaling Server).
//!
//! Clean-room Rust implementation of the macOS `手机投屏.app` + `Odmf.framework` signaling stack:
//!   1. `Oplus_Cast` DataBus messages (`cast_ability_sync`: `pc_devicetype_supportodmf`, `rsp_odmf_key`, disconnect).
//!   2. `OdmfSignalingServer` TCP listener with 2-byte big-endian length framing:
//!      - Plaintext `OdmfAuthRequest` -> Phone `OdmfAuthResponse` (P-256 ECDH + AES-256-GCM identity proof)
//!      - Plaintext `AuthSuccess` (encrypted `odmf_key` + `odmf_id` under ECDH shared key)
//!      - `PairRequest` -> `PairSuccess`
//!      - Encrypted signaling frames: `0x01 || aad(13B) || iv(12B) || AES-256-GCM(key=odmf_key, plaintext || 16B tag)`
//!      - `ping` -> `pong`, plus WebRTC SDP / ICE / `SET_PARAMETER` message logging & relay hooks.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p256::{
    elliptic_curve::{sec1::ToEncodedPoint, PublicKey},
    SecretKey,
};
use rand::Rng;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{info, warn};

use crate::cast_webrtc::{self, OdmfWebRtcSession};
use crate::databus::DataBusMsg;

/// DataBus topic used by O+ Connect Screen Mirroring / App Cast.
pub const TOPIC_CAST: &str = "Oplus_Cast";

/// RFC 5480 SubjectPublicKeyInfo (SPKI) DER prefix for uncompressed NIST P-256 public keys (65B SEC1 point follows).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Generate a random ASCII digit string of length `len` (matches `AuthUtil::GetRandomNumString`).
pub fn random_num_string(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| (b'0' + rng.gen_range(0..10u8)) as char)
        .collect()
}

/// Encode a P-256 public key as SubjectPublicKeyInfo DER (matches OpenSSL `i2d_EC_PUBKEY`).
pub fn encode_p256_spki_der(pub_key: &PublicKey<p256::NistP256>) -> Vec<u8> {
    let pt = pub_key.to_encoded_point(false);
    let mut out = Vec::with_capacity(P256_SPKI_PREFIX.len() + pt.as_bytes().len());
    out.extend_from_slice(&P256_SPKI_PREFIX);
    out.extend_from_slice(pt.as_bytes());
    out
}

/// Decode a P-256 SubjectPublicKeyInfo DER public key (matches OpenSSL `d2i_EC_PUBKEY`).
pub fn decode_p256_spki_der(der: &[u8]) -> Result<PublicKey<p256::NistP256>> {
    // Standard 91-byte uncompressed SPKI DER
    if der.len() == P256_SPKI_PREFIX.len() + 65 && der.starts_with(&P256_SPKI_PREFIX) {
        return PublicKey::<p256::NistP256>::from_sec1_bytes(&der[P256_SPKI_PREFIX.len()..])
            .map_err(|e| anyhow!("invalid P-256 SEC1 point: {e}"));
    }
    // Fallback: locate 0x03 0x42 0x00 0x04 bitstring header inside any valid SPKI DER
    if let Some(pos) = der.windows(4).position(|w| w == [0x03, 0x42, 0x00, 0x04]) {
        let sec1 = &der[pos + 3..];
        if sec1.len() >= 65 {
            return PublicKey::<p256::NistP256>::from_sec1_bytes(&sec1[..65])
                .map_err(|e| anyhow!("invalid P-256 SEC1 point (fallback): {e}"));
        }
    }
    Err(anyhow!("unsupported P-256 SPKI DER ({} bytes)", der.len()))
}

/// AES-256-GCM encrypt returning `ciphertext || 16-byte tag` (matches BoringSSL `EVP_AEAD_CTX_seal`).
pub fn aes256_gcm_encrypt(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES-256-GCM init: {e}"))?;
    let nonce = Nonce::from_slice(iv);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| anyhow!("AES-256-GCM encrypt: {e}"))
}

/// AES-256-GCM decrypt where `ct_and_tag` is `ciphertext || 16-byte tag` (matches `EVP_AEAD_CTX_open`).
pub fn aes256_gcm_decrypt(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES-256-GCM init: {e}"))?;
    let nonce = Nonce::from_slice(iv);
    cipher
        .decrypt(nonce, Payload { msg: ct_and_tag, aad })
        .map_err(|e| anyhow!("AES-256-GCM decrypt: {e}"))
}

/// Session authentication state matching `Odmf.framework`'s `AuthInfo` + `AuthUtil`.
#[derive(Clone)]
pub struct OdmfAuthInfo {
    pub odmf_id: String,
    pub odmf_key: [u8; 32],
    pub secret_key: SecretKey,
    pub public_key_b64: String,
    pub timestamp: i64,
    pub auth_version: i32,
}

impl OdmfAuthInfo {
    pub fn generate() -> Self {
        let odmf_id = random_num_string(8);
        let key_str = random_num_string(32);
        let mut odmf_key = [0u8; 32];
        odmf_key.copy_from_slice(key_str.as_bytes());
        let secret_key = SecretKey::random(&mut rand::thread_rng());
        let pub_der = encode_p256_spki_der(&secret_key.public_key());
        let public_key_b64 = B64.encode(&pub_der);
        Self {
            odmf_id,
            odmf_key,
            secret_key,
            public_key_b64,
            timestamp: now_epoch_ms(),
            auth_version: 1,
        }
    }

    /// JSON string sent inside `rsp_odmf_key`'s `odmf_auth_info` field (`AuthUtil::ConvertAuthInfoToJson`).
    pub fn to_json_string(&self) -> String {
        json!({
            "id": B64.encode(self.odmf_id.as_bytes()),
            "public_key": self.public_key_b64,
            "timestamp": self.timestamp.to_string(),
            "auth_version": self.auth_version,
        })
        .to_string()
    }

    /// Compute 32-byte P-256 ECDH shared secret with the phone's SPKI DER public key.
    pub fn compute_shared_key(&self, client_pub_b64: &str) -> Result<[u8; 32]> {
        let cleaned: String = client_pub_b64.chars().filter(|c| !c.is_whitespace()).collect();
        let der = B64.decode(&cleaned).context("base64 decode client public_key")?;
        let peer_pub = decode_p256_spki_der(&der)?;
        let shared = p256::ecdh::diffie_hellman(self.secret_key.to_nonzero_scalar(), peer_pub.as_affine());
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes().as_slice());
        Ok(out)
    }

    /// Verify the phone's `OdmfAuthResponse` `auth_info` and return the derived 32-byte ECDH `shared_key`.
    pub fn verify_client_identity(
        &self,
        client_pub_b64: &str,
        encrypt_cipher_b64: &str,
        iv_b64: &str,
        timestamp_aad: &str,
    ) -> Result<[u8; 32]> {
        let shared_key = self.compute_shared_key(client_pub_b64)?;
        let iv_bytes = B64
            .decode(iv_b64.trim())
            .context("base64 decode auth iv")?;
        let iv: [u8; 12] = iv_bytes
            .try_into()
            .map_err(|v: Vec<u8>| anyhow!("auth iv len {} != 12", v.len()))?;
        let ct_bytes = B64
            .decode(encrypt_cipher_b64.trim())
            .context("base64 decode auth encrypt_cipher")?;
        let pt = aes256_gcm_decrypt(&shared_key, &iv, timestamp_aad.as_bytes(), &ct_bytes)?;
        if pt.as_slice() != self.odmf_id.as_bytes() {
            return Err(anyhow!(
                "odmf_id mismatch: got {:?}, expected {:?}",
                String::from_utf8_lossy(&pt),
                self.odmf_id
            ));
        }
        Ok(shared_key)
    }

    /// Build the plaintext `AuthSuccess` JSON frame sent to the phone after `VerifyClientIdentity` passes.
    pub fn build_auth_success_json(&self, shared_key: &[u8; 32]) -> Result<String> {
        let inner = json!({
            "key": B64.encode(&self.odmf_key),
            "id": B64.encode(self.odmf_id.as_bytes()),
        })
        .to_string();
        let iv_str = random_num_string(12);
        let ts_aad = random_num_string(13);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(iv_str.as_bytes());
        let ct = aes256_gcm_encrypt(shared_key, &iv, ts_aad.as_bytes(), inner.as_bytes())?;
        Ok(json!({
            "cmd": "AuthSuccess",
            "timestamp": ts_aad,
            "iv": B64.encode(&iv),
            "encrypt_cipher": B64.encode(&ct),
            "auth_version": self.auth_version,
        })
        .to_string())
    }
}

/// Encrypt an Odmf signaling payload into `0x01 || aad(13B) || iv(12B) || ct_and_tag`.
pub fn encrypt_signaling_payload(odmf_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let iv_str = random_num_string(12);
    let aad_str = random_num_string(13);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(iv_str.as_bytes());
    let ct = aes256_gcm_encrypt(odmf_key, &iv, aad_str.as_bytes(), plaintext)?;
    let mut out = Vec::with_capacity(1 + 13 + 12 + ct.len());
    out.push(0x01);
    out.extend_from_slice(aad_str.as_bytes());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an Odmf signaling payload (`0x01 || aad(13B) || iv(12B) || ct_and_tag`).
pub fn decrypt_signaling_payload(odmf_key: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>> {
    if frame.len() <= 26 || frame[0] != 0x01 {
        return Err(anyhow!("invalid encrypted signaling frame (len={})", frame.len()));
    }
    let aad = &frame[1..14];
    let iv: [u8; 12] = frame[14..26].try_into().unwrap();
    let ct_and_tag = &frame[26..];
    aes256_gcm_decrypt(odmf_key, &iv, aad, ct_and_tag)
}

/// Write a 2-byte big-endian length-prefixed frame to an Odmf signaling TCP stream.
async fn write_odmf_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| anyhow!("Odmf signaling frame too large: {}B", payload.len()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

/// Read a 2-byte big-endian length-prefixed frame from an Odmf signaling TCP stream.
async fn read_odmf_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Build `Oplus_Cast` DataBus `pc_devicetype_supportodmf` message (`CastMessageManager::sendParameters`).
pub fn build_cast_send_parameters(
    local_dev_id: [u8; 6],
    peer_dev_id: [u8; 6],
    cast_component: &str,
    seq: u64,
) -> DataBusMsg {
    let body = json!({
        "castComponent": cast_component,
        "device_type": "Mac",
        "pc_support_odmf": true,
        "mirageFrom": 0,
        "notifyKey": "",
        "audioPath": 0,
        "castMode": 0,
        "version": "17.100.15",
    })
    .to_string();
    let cast_msg = json!({
        "msg_type": 0,
        "msg_cmd": "pc_devicetype_supportodmf",
        "msg_body": body,
        "msg_value": 0,
        "client_id": -1,
    })
    .to_string();
    DataBusMsg::build_topic_data(
        local_dev_id,
        peer_dev_id,
        TOPIC_CAST,
        "cast_ability_sync",
        &cast_msg,
        seq,
    )
}

/// Build `Oplus_Cast` DataBus `rsp_odmf_key` message (`ScreenMirrorController::processSinkFlow`).
pub fn build_cast_rsp_odmf_key(
    local_dev_id: [u8; 6],
    peer_dev_id: [u8; 6],
    server_ip: &str,
    port: u16,
    auth_info: &OdmfAuthInfo,
    client_id: i32,
    component_name: &str,
    seq: u64,
) -> DataBusMsg {
    let body = json!({
        "port": port as i32,
        "odmf_auth_info": auth_info.to_json_string(),
        "server_ip": server_ip,
        "client_id": client_id,
        "component_name": component_name,
        "notifyKey": "",
        "privacyProtect": true,
    })
    .to_string();
    let cast_msg = json!({
        "msg_type": 0,
        "msg_cmd": "rsp_odmf_key",
        "msg_body": body,
        "msg_value": 0,
        "client_id": client_id,
    })
    .to_string();
    DataBusMsg::build_topic_data(
        local_dev_id,
        peer_dev_id,
        TOPIC_CAST,
        "cast_ability_sync",
        &cast_msg,
        seq,
    )
}

/// Build `Oplus_Cast` DataBus disconnect message (`CastMessageManager::sendCastDisconnect`).
pub fn build_cast_disconnect(
    local_dev_id: [u8; 6],
    peer_dev_id: [u8; 6],
    client_id: i32,
    seq: u64,
) -> DataBusMsg {
    let cast_msg = json!({
        "msg_type": 0,
        "msg_cmd": "cast_disconnect",
        "msg_body": "",
        "msg_value": 0,
        "client_id": client_id,
    })
    .to_string();
    DataBusMsg::build_topic_data(
        local_dev_id,
        peer_dev_id,
        TOPIC_CAST,
        "cast_ability_sync",
        &cast_msg,
        seq,
    )
}

/// Build `Oplus_Cast` DataBus `pc_control` / `accept_pc_control` message (`ReverseControlManager::sendReverseControl`).
/// Required so the phone's `heycast_RemoteDataHandler` registers the `uibc` handler for touch & key injection.
pub fn build_cast_accept_pc_control(
    local_dev_id: [u8; 6],
    peer_dev_id: [u8; 6],
    client_id: i32,
    seq: u64,
) -> DataBusMsg {
    let cast_msg = json!({
        "msg_type": 0,
        "msg_cmd": "accept_pc_control",
        "msg_body": "true",
        "msg_value": 0,
        "client_id": client_id,
    })
    .to_string();
    DataBusMsg::build_topic_data(
        local_dev_id,
        peer_dev_id,
        TOPIC_CAST,
        "pc_control",
        &cast_msg,
        seq,
    )
}

/// Build `Oplus_Cast` DataBus audio output switch (`CastMessageManager::setAudioOutputPath`).
/// `mode`: `"pc_audio_output"` | `"phone_audio_output"` | `"both_audio_output"`.
pub fn build_cast_audio_output_path(
    local_dev_id: [u8; 6],
    peer_dev_id: [u8; 6],
    mode: &str,
    seq: u64,
) -> DataBusMsg {
    let cast_msg = json!({
        "msg_type": 0,
        "msg_cmd": "pc_vdc_audio_event",
        "msg_body": mode,
        "msg_value": 0,
        "client_id": -1,
    })
    .to_string();
    DataBusMsg::build_topic_data(
        local_dev_id,
        peer_dev_id,
        TOPIC_CAST,
        "cast_ability_sync",
        &cast_msg,
        seq,
    )
}

/// Events emitted by the `OdmfSignalingServer` for the WebRTC media pipeline.
#[derive(Debug, Clone)]
pub enum OdmfSignalingEvent {
    Authed {
        remote_bus_id: String,
        remote_user_id: String,
        remote_app_id: String,
    },
    Paired,
    SignalMessage {
        cmd: String,
        raw_json: Value,
    },
    Disconnected,
}

/// Running Odmf TCP signaling server for one Screen Mirror / App Cast session.
pub struct OdmfSignalingServer {
    pub port: u16,
    pub auth_info: OdmfAuthInfo,
    pub client_id: i32,
    pub component_name: String,
    pub reverse_ctrl_tx: broadcast::Sender<Vec<u8>>,
    video_ready_rx: watch::Receiver<bool>,
    unlock_prompt_sent: Arc<AtomicBool>,
    screen_off_inflight: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

impl OdmfSignalingServer {
    /// Start an Odmf TCP signaling server on `0.0.0.0:0` ready for the phone to connect.
    pub async fn start(client_id: i32, component_name: String) -> Result<Self> {
        let listener = TcpListener::bind("0.0.0.0:0").await?;
        let port = listener.local_addr()?.port();
        let auth_info = OdmfAuthInfo::generate();
        let (reverse_ctrl_tx, _) = broadcast::channel::<Vec<u8>>(256);
        let (video_ready_tx, video_ready_rx) = watch::channel(false);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let auth_clone = auth_info.clone();
        let ctrl_tx_clone = reverse_ctrl_tx.clone();
        info!(
            "OdmfSignalingServer listening on 0.0.0.0:{port} (odmf_id={}, component={:?})",
            auth_info.odmf_id, component_name
        );

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        info!("OdmfSignalingServer :{port} shutting down");
                        break;
                    }
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                info!("OdmfSignalingServer :{port} accepted phone connection from {peer}");
                                let auth = auth_clone.clone();
                                let ctrl_rx = ctrl_tx_clone.subscribe();
                                let ready_tx = video_ready_tx.clone();
                                let stop_rx = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_odmf_client(stream, peer, auth, client_id as u32, ctrl_rx, ready_tx, stop_rx).await {
                                        warn!("OdmfSignalingServer client {peer} ended: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("OdmfSignalingServer :{port} accept error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            port,
            auth_info,
            client_id,
            component_name,
            reverse_ctrl_tx,
            video_ready_rx,
            unlock_prompt_sent: Arc::new(AtomicBool::new(false)),
            screen_off_inflight: Arc::new(AtomicBool::new(false)),
            shutdown_tx,
        })
    }

    pub fn send_reverse_control(&self, pkt: Vec<u8>) {
        let _ = self.reverse_ctrl_tx.send(pkt);
    }

    pub fn is_video_ready(&self) -> bool {
        *self.video_ready_rx.borrow()
    }

    /// Clear the one-shot guard so a future lock cycle during the same cast can reveal the keypad again.
    pub fn reset_unlock_prompt(&self) {
        self.unlock_prompt_sent.store(false, Ordering::SeqCst);
    }

    /// Locked-phone-across-the-room helper (main mirror `client_id == 0` only):
    /// Waits for the ODMF video WebRTC session + native auto-wake (`kc=338+224`), then injects a
    /// single clean bottom-to-top swipe-up so the ColorOS PIN/password keypad appears on the cast window.
    pub fn trigger_unlock_prompt(&self) {
        if self.client_id != 0 {
            return;
        }
        if self.unlock_prompt_sent.swap(true, Ordering::SeqCst) {
            return;
        }
        let ctrl_tx = self.reverse_ctrl_tx.clone();
        let mut ready_rx = self.video_ready_rx.clone();
        let mut stop_rx = self.shutdown_tx.subscribe();
        let sent_flag = self.unlock_prompt_sent.clone();
        tokio::spawn(async move {
            // Wait up to 15s for the video WebRTC SDP answer so the DataChannel is coming up.
            if !*ready_rx.borrow() {
                let wait_ready = async {
                    loop {
                        if ready_rx.changed().await.is_err() {
                            return false;
                        }
                        if *ready_rx.borrow() {
                            return true;
                        }
                    }
                };
                let ok = tokio::select! {
                    _ = stop_rx.changed() => false,
                    res = tokio::time::timeout(std::time::Duration::from_secs(15), wait_ready) => {
                        res.unwrap_or(false)
                    }
                };
                if !ok {
                    sent_flag.store(false, Ordering::SeqCst);
                    return;
                }
            }

            // Give OdmfDataChannel::on_open + native auto-wake (kc=338+224) time to light the lock screen.
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(900)) => {}
            }
            if !cast_webrtc::is_phone_screen_off_or_locked() {
                return;
            }

            // Ensure the lock screen is awake before swiping (kc=338 is heycast's non-locking screen-bright wake).
            let _ = ctrl_tx.send(cast_webrtc::encode_key_event(0, 338, 0, 0));
            let _ = ctrl_tx.send(cast_webrtc::encode_key_event(1, 338, 0, 0));
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(350)) => {}
            }
            if !cast_webrtc::is_phone_screen_off_or_locked() {
                return;
            }

            // Single smooth bottom-to-top swipe-up in 1220x2712 logical coords to dismiss the lock curtain
            // and bring up the PIN/password keypad cleanly.
            info!("  <- Auto-unlock-prompt: TX ReverseControl swipe-up to reveal PIN/password keypad (cid=0)");
            let (w, h, x) = (1220u16, 2712u16, 610u32);
            let ys = [2150u32, 1900, 1650, 1400, 1150, 900, 650];
            let _ = ctrl_tx.send(cast_webrtc::encode_touch_event(0, x, ys[0], w, h, 0));
            for &y in &ys[1..ys.len() - 1] {
                tokio::select! {
                    _ = stop_rx.changed() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(22)) => {}
                }
                let _ = ctrl_tx.send(cast_webrtc::encode_touch_event(2, x, y, w, h, 0));
            }
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(22)) => {}
            }
            let _ = ctrl_tx.send(cast_webrtc::encode_touch_event(1, x, *ys.last().unwrap(), w, h, 0));
        });
    }

    /// Turn the phone's physical OLED display OFF without locking via ColorOS 17's native
    /// `CastManagerService` (`enableCMS=true`, `setCastMode=1`, auto-enabled by `com.oplus.cast`
    /// `Lk2/g;->N` on `SYNERGY_MAC` main mirror cast `client_id == 0`).
    ///
    /// While `CastManagerService` has `bCastStatus == true`, `OplusPowerManagerHelper` intercepts
    /// `KEYCODE_POWER` (`26`, `goToSleepInternal ignore. reason=4`) and calls `setDisplayPowerMode(0)`
    /// while holding `mWakeLock`, keeping the phone awake, unlocked, and casting.
    ///
    /// Guarded so it NEVER fires for secondary app casts (`client_id != 0`), NEVER fires while
    /// locked, and deduplicates rapid unlock events (`SyncLockStatus` + DataSync `15001`).
    pub fn schedule_cast_screen_off(&self, delay_ms: u64) {
        if self.client_id != 0 {
            return;
        }
        if self.screen_off_inflight.swap(true, Ordering::SeqCst) {
            return;
        }
        let ctrl_tx = self.reverse_ctrl_tx.clone();
        let mut ready_rx = self.video_ready_rx.clone();
        let mut stop_rx = self.shutdown_tx.subscribe();
        let inflight = self.screen_off_inflight.clone();
        tokio::spawn(async move {
            if !*ready_rx.borrow() {
                let wait_ready = async {
                    loop {
                        if ready_rx.changed().await.is_err() {
                            return false;
                        }
                        if *ready_rx.borrow() {
                            return true;
                        }
                    }
                };
                let ok = tokio::select! {
                    _ = stop_rx.changed() => false,
                    res = tokio::time::timeout(std::time::Duration::from_secs(10), wait_ready) => {
                        res.unwrap_or(false)
                    }
                };
                if !ok {
                    inflight.store(false, Ordering::SeqCst);
                    return;
                }
            }

            if delay_ms > 0 {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        inflight.store(false, Ordering::SeqCst);
                        return;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                }
            }

            if cast_webrtc::is_phone_screen_off_or_locked() {
                info!("  CastScreenOff skipped: phone is currently locked/off");
                inflight.store(false, Ordering::SeqCst);
                return;
            }

            info!("  <- CastScreenOff: TX ReverseControl KEYCODE_POWER (26) for non-locking physical screen off (cid=0)");
            let _ = ctrl_tx.send(cast_webrtc::encode_key_event(0, 26, 0, 0));
            tokio::select! {
                _ = stop_rx.changed() => {
                    inflight.store(false, Ordering::SeqCst);
                    return;
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
            let _ = ctrl_tx.send(cast_webrtc::encode_key_event(1, 26, 0, 0));

            // 2s cooldown so duplicate unlock notifications (SyncLockStatus + DataSync 15001) cannot toggle it back on.
            tokio::select! {
                _ = stop_rx.changed() => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            }
            inflight.store(false, Ordering::SeqCst);
        });
    }

    pub fn stop(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Return true if an ODMF `"send"` `msg` payload (either JSON string or JSON object) is a WebRTC SDP `"answer"`.
fn is_sdp_answer_msg(inner_msg: &Value) -> bool {
    match inner_msg {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(|t| t == "answer"))
            .unwrap_or(false),
        Value::Object(map) => map.get("type").and_then(|t| t.as_str()) == Some("answer"),
        _ => false,
    }
}

async fn handle_odmf_client(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    auth: OdmfAuthInfo,
    client_id: u32,
    mut ctrl_rx: broadcast::Receiver<Vec<u8>>,
    video_ready_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);

    // Step 1: Send OdmfAuthRequest (plaintext)
    let auth_req = json!({
        "cmd": "OdmfAuthRequest",
        "msg": now_epoch_ms(),
        "auth_version": auth.auth_version,
    })
    .to_string();
    write_odmf_frame(&mut stream, auth_req.as_bytes()).await?;
    info!("  <- ODMF TX OdmfAuthRequest ({}B) to {peer}", auth_req.len());

    let mut authed = false;
    let mut use_encryption = true;
    let mut is_audio = false;
    let mut webrtc_session: Option<OdmfWebRtcSession> = None;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(String, String, bool)>();
    let local_bus_id_video = format!("11{}", random_num_string(6));
    let local_bus_id_audio = format!("00000{}", random_num_string(8));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                let bye = json!({"cmd": "bye"}).to_string();
                let bye_wire = if use_encryption {
                    encrypt_signaling_payload(&auth.odmf_key, bye.as_bytes()).unwrap_or_else(|_| bye.as_bytes().to_vec())
                } else {
                    bye.as_bytes().to_vec()
                };
                let _ = write_odmf_frame(&mut stream, &bye_wire).await;
                if let Some(ref sess) = webrtc_session {
                    sess.close().await;
                }
                info!("  ODMF client {peer} (audio={is_audio}) closed cleanly on stop");
                break;
            }
            Ok(pkt) = ctrl_rx.recv(), if !is_audio => {
                if let Some(ref sess) = webrtc_session {
                    if let Err(e) = sess.send_reverse_control(pkt).await {
                        warn!("  ReverseControl DC send failed: {e}");
                    }
                }
            }
            maybe_out = out_rx.recv() => {
                if let Some((cmd, json_str, encrypt)) = maybe_out {
                    let do_enc = encrypt && use_encryption;
                    let wire = if do_enc {
                        encrypt_signaling_payload(&auth.odmf_key, json_str.as_bytes())?
                    } else {
                        json_str.as_bytes().to_vec()
                    };
                    write_odmf_frame(&mut stream, &wire).await?;
                    info!("  <- ODMF TX ({peer}, audio={is_audio}, cmd={cmd:?}, enc={do_enc}, {}B)", wire.len());
                }
            }
            frame_res = read_odmf_frame(&mut stream) => {
                let raw = frame_res?;
                if raw.is_empty() {
                    continue;
                }
                let (was_enc, text) = if raw[0] == 0x01 {
                    let pt = decrypt_signaling_payload(&auth.odmf_key, &raw)?;
                    (true, String::from_utf8_lossy(&pt).to_string())
                } else {
                    (false, String::from_utf8_lossy(&raw).to_string())
                };
                let preview: String = text.chars().take(600).collect();
                info!("  -> ODMF RX ({peer}, audio={is_audio}, enc={was_enc}, {}B): {preview}", text.len());

                let v: Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("  ODMF RX non-JSON ({e}): {preview}");
                        continue;
                    }
                };
                let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
                match cmd {
                    "OdmfAuthResponse" => {
                        if let Some(bus_id) = v.get("local_transportbus_id").and_then(|x| x.as_str()) {
                            is_audio = bus_id.starts_with("00000");
                        }
                        let auth_val = match v.get("auth_info") {
                            Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
                            Some(obj @ Value::Object(_)) => obj.clone(),
                            _ => Value::Null,
                        };
                        let pub_k = auth_val.get("public_key").and_then(|x| x.as_str()).unwrap_or("");
                        let cipher = auth_val.get("encrypt_cipher").and_then(|x| x.as_str()).unwrap_or("");
                        let iv = auth_val.get("iv").and_then(|x| x.as_str()).unwrap_or("");
                        let ts = auth_val
                            .get("timestamp")
                            .and_then(|x| x.as_str().map(String::from).or_else(|| x.as_i64().map(|n| n.to_string())))
                            .unwrap_or_default();

                        if pub_k.is_empty() && peer.ip().is_loopback() {
                            authed = true;
                            use_encryption = false;
                            info!("  *** ODMF AUTH ACCEPTED (USB/loopback plaintext) *** phone={peer} audio={is_audio}");
                            let ok_json = json!({
                                "cmd": "AuthSuccess",
                                "auth_version": auth.auth_version,
                            })
                            .to_string();
                            write_odmf_frame(&mut stream, ok_json.as_bytes()).await?;
                            info!("  <- ODMF TX AuthSuccess plaintext ({}B, audio={is_audio})", ok_json.len());

                            let pair_ok = json!({
                                "cmd": "PairSuccess",
                                "remote_transportbus_id": if is_audio { &local_bus_id_audio } else { &local_bus_id_video },
                                "remote_user_id": "1234",
                                "remote_user_name": "mac_sink",
                                "platform": "mac",
                                "high_performance": false,
                                "x264": false,
                            })
                            .to_string();
                            write_odmf_frame(&mut stream, pair_ok.as_bytes()).await?;
                            info!("  <- ODMF TX PairSuccess (USB plaintext, {}B, audio={is_audio})", pair_ok.len());

                            if webrtc_session.is_none() {
                                match OdmfWebRtcSession::start(is_audio, client_id, out_tx.clone(), shutdown_rx.clone()).await {
                                    Ok(sess) => webrtc_session = Some(sess),
                                    Err(e) => warn!("  Failed to start WebRTC session (cid={client_id}, audio={is_audio}): {e}"),
                                }
                            }
                        } else {
                            match auth.verify_client_identity(pub_k, cipher, iv, &ts) {
                                Ok(shared_key) => {
                                    authed = true;
                                    info!("  *** ODMF AUTH VERIFIED! *** phone={peer} audio={is_audio} (ECDH + AES-256-GCM OK)");
                                    let ok_json = auth.build_auth_success_json(&shared_key)?;
                                    write_odmf_frame(&mut stream, ok_json.as_bytes()).await?;
                                    info!("  <- ODMF TX AuthSuccess ({}B, audio={is_audio})", ok_json.len());
                                }
                                Err(e) => {
                                    warn!("  ODMF VerifyClientIdentity FAILED: {e}");
                                    let fail_json = json!({"cmd": "AuthFail"}).to_string();
                                    let _ = write_odmf_frame(&mut stream, fail_json.as_bytes()).await;
                                    return Err(e);
                                }
                            }
                        }
                    }
                    "PairRequest" => {
                        if !authed {
                            warn!("  ODMF PairRequest before auth — ignoring");
                            continue;
                        }
                        let pair_ok = json!({
                            "cmd": "PairSuccess",
                            "remote_transportbus_id": if is_audio { &local_bus_id_audio } else { &local_bus_id_video },
                            "remote_user_id": "1234",
                            "remote_user_name": "mac_sink",
                            "platform": "mac",
                            "high_performance": false,
                            "x264": false,
                        })
                        .to_string();
                        write_odmf_frame(&mut stream, pair_ok.as_bytes()).await?;
                        info!("  <- ODMF TX PairSuccess (on PairRequest, {}B, audio={is_audio})", pair_ok.len());

                        if webrtc_session.is_none() {
                            match OdmfWebRtcSession::start(is_audio, client_id, out_tx.clone(), shutdown_rx.clone()).await {
                                Ok(sess) => webrtc_session = Some(sess),
                                Err(e) => warn!("  Failed to start WebRTC session (cid={client_id}, audio={is_audio}): {e}"),
                            }
                        }
                    }
                    "ping" => {
                        let pong = json!({"cmd": "pong"}).to_string();
                        write_odmf_frame(&mut stream, pong.as_bytes()).await?;
                    }
                    "send" => {
                        let inner_msg = v.get("msg").cloned().unwrap_or(Value::Null);
                        if !is_audio && is_sdp_answer_msg(&inner_msg) {
                            info!("  ODMF video WebRTC SDP answer received (cid={client_id}) -> video_ready=true");
                            let _ = video_ready_tx.send(true);
                        }
                        if let Some(ref sess) = webrtc_session {
                            if let Err(e) = sess.handle_signaling_msg(&inner_msg).await {
                                warn!("  WebRTC handle_signaling_msg error (audio={is_audio}): {e}");
                            }
                        }
                    }
                    "customBroadcast" => {
                        let s = v.to_string();
                        if s.contains("REMOTE_DISCONNECT") {
                            info!("  ODMF peer sent REMOTE_DISCONNECT (cid={client_id}, audio={is_audio}) — closing session");
                            if let Some(ref sess) = webrtc_session {
                                sess.close().await;
                            }
                            break;
                        } else if s.contains("ROTATION") {
                            if let Some(msg_str) = v.get("data").and_then(|d| d.get("msg")).and_then(|m| m.as_str()) {
                                if let Ok(inner) = serde_json::from_str::<serde_json::Value>(msg_str) {
                                    if let Some(rot) = inner.get("rotation").and_then(|r| r.as_i64()) {
                                        let path = format!("/tmp/oplus-connect-rotation-{client_id}.flag");
                                        let _ = std::fs::write(&path, rot.to_string());
                                        info!("  ODMF ROTATION (cid={client_id}) -> {rot}");
                                    }
                                }
                            }
                        } else {
                            info!("  ODMF customBroadcast (audio={is_audio}) full={v}");
                        }
                    }
                    "bye" => {
                        info!("  ODMF peer sent `bye` (audio={is_audio}) — closing session");
                        if let Some(ref sess) = webrtc_session {
                            sess.close().await;
                        }
                        break;
                    }
                    other => {
                        info!("  ODMF unhandled cmd={other:?} (audio={is_audio}) full={v}");
                    }
                }
            }
        }
    }
    if let Some(ref sess) = webrtc_session {
        sess.close().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odmf_auth_and_encrypted_frame_roundtrip() {
        let server_auth = OdmfAuthInfo::generate();
        let phone_secret = SecretKey::random(&mut rand::thread_rng());
        let phone_pub_b64 = B64.encode(encode_p256_spki_der(&phone_secret.public_key()));

        // Phone derives shared key from server's SPKI DER public key
        let server_pub = decode_p256_spki_der(&B64.decode(&server_auth.public_key_b64).unwrap()).unwrap();
        let phone_shared = p256::ecdh::diffie_hellman(phone_secret.to_nonzero_scalar(), server_pub.as_affine());
        let mut phone_key = [0u8; 32];
        phone_key.copy_from_slice(phone_shared.raw_secret_bytes().as_slice());

        // Phone encrypts server's odmf_id with AES-256-GCM(phone_key, iv, aad=ts)
        let iv_str = random_num_string(12);
        let ts_aad = random_num_string(13);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(iv_str.as_bytes());
        let ct = aes256_gcm_encrypt(&phone_key, &iv, ts_aad.as_bytes(), server_auth.odmf_id.as_bytes()).unwrap();

        // Server verifies phone identity
        let verified_key = server_auth
            .verify_client_identity(&phone_pub_b64, &B64.encode(&ct), &B64.encode(&iv), &ts_aad)
            .unwrap();
        assert_eq!(verified_key, phone_key);

        // Server builds AuthSuccess & phone decrypts odmf_key + odmf_id
        let ok_str = server_auth.build_auth_success_json(&verified_key).unwrap();
        let ok_val: Value = serde_json::from_str(&ok_str).unwrap();
        let s_iv: [u8; 12] = B64.decode(ok_val["iv"].as_str().unwrap()).unwrap().try_into().unwrap();
        let s_ct = B64.decode(ok_val["encrypt_cipher"].as_str().unwrap()).unwrap();
        let s_aad = ok_val["timestamp"].as_str().unwrap().as_bytes();
        let inner_pt = aes256_gcm_decrypt(&phone_key, &s_iv, s_aad, &s_ct).unwrap();
        let inner_val: Value = serde_json::from_slice(&inner_pt).unwrap();
        assert_eq!(B64.decode(inner_val["key"].as_str().unwrap()).unwrap(), server_auth.odmf_key);
        assert_eq!(B64.decode(inner_val["id"].as_str().unwrap()).unwrap(), server_auth.odmf_id.as_bytes());

        // Encrypted signaling frame roundtrip (`0x01 || aad(13) || iv(12) || ct+tag`)
        let sample = br#"{"cmd":"send","msg":"{\"type\":\"offer\",\"sdp\":\"v=0\"}"}"#;
        let enc = encrypt_signaling_payload(&server_auth.odmf_key, sample).unwrap();
        assert_eq!(enc[0], 0x01);
        assert_eq!(enc.len(), 1 + 13 + 12 + sample.len() + 16);
        let dec = decrypt_signaling_payload(&server_auth.odmf_key, &enc).unwrap();
        assert_eq!(dec, sample);
    }

    #[test]
    fn sdp_answer_detection_handles_string_and_object() {
        let as_str = Value::String(r#"{"type":"answer","sdp":"v=0"}"#.to_string());
        let as_obj = json!({"type": "answer", "sdp": "v=0"});
        let candidate = Value::String(r#"{"type":"candidate","candidate":"..."}"#.to_string());
        assert!(is_sdp_answer_msg(&as_str));
        assert!(is_sdp_answer_msg(&as_obj));
        assert!(!is_sdp_answer_msg(&candidate));
        assert!(!is_sdp_answer_msg(&Value::Null));
    }
}
