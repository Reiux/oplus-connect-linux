use sha2::{Digest, Sha256};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

/// Maximum image size to sync over DataBus clipboard (4 MiB).
const MAX_CLIPBOARD_IMAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ClipboardItem {
    Text(String),
    Image {
        png_bytes: Vec<u8>,
        width: u32,
        height: u32,
    },
}

/// Bidirectional Linux clipboard bridge supporting both Wayland (`wl-copy`/`wl-paste`)
/// and X11 (`xclip`/`xsel`) for text and PNG images.
#[derive(Clone, Default)]
pub struct ClipboardBridge {
    last_text: Arc<RwLock<String>>,
    last_img_hash: Arc<RwLock<[u8; 32]>>,
}

fn is_wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// Read the user's "Sync clipboards" toggle live from Electron's persisted `config.json`.
fn is_clipboard_sync_enabled() -> bool {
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
    if let Some(map) = v.get("castScreenSettingMap").and_then(|x| x.as_object()) {
        for (_dev, cfg) in map {
            if let Some(b) = cfg.get("peerClipboardOn").and_then(|x| x.as_bool()) {
                return b;
            }
            if let Some(n) = cfg.get("clipboardSyncAbility").and_then(|x| x.as_i64()) {
                return n != 0;
            }
        }
    }
    true
}

async fn write_clipboard_bytes(mime: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    if is_wayland() {
        let mut cmd = Command::new("wl-copy");
        if let Some(m) = mime {
            cmd.args(["--type", m]);
        }
        if let Ok(mut child) = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(bytes).await;
            }
            let _ = child.wait().await;
            return Ok(());
        }
    }
    // X11 fallback: `xclip -selection clipboard` (supports both text and image/png)
    let mut xclip = Command::new("xclip");
    xclip.args(["-selection", "clipboard", "-i"]);
    if let Some(m) = mime {
        xclip.args(["-t", m]);
    }
    if let Ok(mut child) = xclip
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(bytes).await;
        }
        let _ = child.wait().await;
        return Ok(());
    }
    // Secondary X11 fallback for text: `xsel --clipboard --input`
    if mime.is_none() {
        if let Ok(mut child) = Command::new("xsel")
            .args(["--clipboard", "--input"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(bytes).await;
            }
            let _ = child.wait().await;
            return Ok(());
        }
    }
    Err("no clipboard tool available (install wl-clipboard for Wayland or xclip/xsel for X11)".into())
}

impl ClipboardBridge {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write text received from the phone into the Linux clipboard without echo-looping.
    pub async fn set_text_from_phone(&self, text: &str) {
        if text.is_empty() || !is_clipboard_sync_enabled() {
            return;
        }
        {
            let mut last = self.last_text.write().await;
            if *last == text {
                return;
            }
            *last = text.to_string();
        }
        match write_clipboard_bytes(None, text.as_bytes()).await {
            Ok(()) => {
                let preview: String = text.chars().take(60).collect();
                info!("Clipboard <- Phone text ({} chars): {:?}", text.len(), preview);
                notify_desktop("O+ Connect • Clipboard", &format!("Copied from phone: {preview}")).await;
            }
            Err(e) => warn!("clipboard write (text) failed: {e}"),
        }
    }

    /// Write a PNG image received from the phone into the Linux clipboard without echo-looping.
    pub async fn set_image_from_phone(&self, png_bytes: &[u8]) {
        if png_bytes.is_empty() || !is_clipboard_sync_enabled() {
            return;
        }
        let hash: [u8; 32] = Sha256::digest(png_bytes).into();
        {
            let mut last = self.last_img_hash.write().await;
            if *last == hash {
                return;
            }
            *last = hash;
        }
        match write_clipboard_bytes(Some("image/png"), png_bytes).await {
            Ok(()) => {
                let (w, h) = parse_png_dimensions(png_bytes).unwrap_or((0, 0));
                info!(
                    "Clipboard <- Phone image ({} bytes, {}x{})",
                    png_bytes.len(),
                    w,
                    h
                );
                notify_desktop(
                    "O+ Connect • Clipboard",
                    &format!("Copied image from phone ({w}x{h})"),
                )
                .await;
            }
            Err(e) => warn!("clipboard write (image/png) failed: {e}"),
        }
    }

    /// Spawn a background watcher that emits Linux clipboard changes (text or PNG image) to `tx`.
    pub fn spawn_watcher(&self, tx: mpsc::UnboundedSender<ClipboardItem>) {
        let last_text = self.last_text.clone();
        let last_img_hash = self.last_img_hash.clone();
        tokio::spawn(async move {
            // Seed with current clipboard so we don't immediately push stale content on connect.
            if let Some(types) = list_wayland_clipboard_types().await {
                if is_image_only_clipboard(&types) {
                    if let Some(png) = read_wayland_clipboard_png().await {
                        *last_img_hash.write().await = Sha256::digest(&png).into();
                    }
                } else if let Some(initial) = read_wayland_clipboard_text().await {
                    *last_text.write().await = initial;
                }
            }

            let mut interval = tokio::time::interval(std::time::Duration::from_millis(700));
            loop {
                interval.tick().await;
                if tx.is_closed() {
                    break;
                }
                if !is_clipboard_sync_enabled() {
                    continue;
                }
                let Some(types) = list_wayland_clipboard_types().await else {
                    continue;
                };

                if is_image_only_clipboard(&types) {
                    if let Some(png) = read_wayland_clipboard_png().await {
                        if png.is_empty() || png.len() > MAX_CLIPBOARD_IMAGE_BYTES {
                            continue;
                        }
                        let hash: [u8; 32] = Sha256::digest(&png).into();
                        let mut last = last_img_hash.write().await;
                        if *last != hash {
                            *last = hash;
                            drop(last);
                            let (width, height) = parse_png_dimensions(&png).unwrap_or((0, 0));
                            if tx
                                .send(ClipboardItem::Image {
                                    png_bytes: png,
                                    width,
                                    height,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                } else if let Some(current) = read_wayland_clipboard_text().await {
                    if current.is_empty() {
                        continue;
                    }
                    let mut last = last_text.write().await;
                    if *last != current {
                        *last = current.clone();
                        drop(last);
                        if tx.send(ClipboardItem::Text(current)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

fn is_image_only_clipboard(types: &str) -> bool {
    let has_png = types.lines().any(|l| l.trim() == "image/png");
    let has_text = types
        .lines()
        .any(|l| matches!(l.trim(), "text/plain" | "text/plain;charset=utf-8" | "UTF8_STRING"));
    has_png && !has_text
}

/// Extract (width, height) from a PNG IHDR chunk (bytes 16..24).
pub fn parse_png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[0..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    Some((w, h))
}

async fn list_wayland_clipboard_types() -> Option<String> {
    if is_wayland() {
        if let Ok(out) = Command::new("wl-paste")
            .arg("--list-types")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        {
            if out.status.success() {
                return String::from_utf8(out.stdout).ok();
            }
        }
    }
    if let Ok(out) = Command::new("xclip")
        .args(["-selection", "clipboard", "-t", "TARGETS", "-o"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    {
        if out.status.success() {
            return String::from_utf8(out.stdout).ok();
        }
    }
    // If only xsel is available on X11, assume plain text
    if !is_wayland() {
        return Some("text/plain".to_string());
    }
    None
}

async fn read_wayland_clipboard_text() -> Option<String> {
    if is_wayland() {
        if let Ok(out) = Command::new("wl-paste")
            .arg("--no-newline")
            .arg("--type")
            .arg("text/plain")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        {
            if out.status.success() {
                return String::from_utf8(out.stdout).ok();
            }
        }
    }
    if let Ok(out) = Command::new("xclip")
        .args(["-selection", "clipboard", "-o"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    {
        if out.status.success() {
            return String::from_utf8(out.stdout).ok();
        }
    }
    if let Ok(out) = Command::new("xsel")
        .args(["--clipboard", "--output"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    {
        if out.status.success() {
            return String::from_utf8(out.stdout).ok();
        }
    }
    None
}

async fn read_wayland_clipboard_png() -> Option<Vec<u8>> {
    if is_wayland() {
        if let Ok(out) = Command::new("wl-paste")
            .arg("--type")
            .arg("image/png")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        {
            if out.status.success() {
                return Some(out.stdout);
            }
        }
    }
    if let Ok(out) = Command::new("xclip")
        .args(["-selection", "clipboard", "-t", "image/png", "-o"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    {
        if out.status.success() {
            return Some(out.stdout);
        }
    }
    None
}

pub async fn notify_desktop(summary: &str, body: &str) {
    let _ = Command::new("notify-send")
        .arg("-a")
        .arg("O+ Connect")
        .arg(summary)
        .arg(body)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}
