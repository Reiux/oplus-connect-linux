//! 1:1 Linux port of macOS O+ Connect notification sync (`notification_sync`).
//!
//! - Parses real ColorOS 17 `HeySynergy_Notification_Add` / `Delete`, `VerificationCode`,
//!   `DeleteVerificationCode`, and `incallui_info` payloads from DataBus.
//! - Applies macOS's exact ignore/silent filters, title/body formatting, and base64 PNG icon caching.
//! - Uses Linux D-Bus (`org.freedesktop.Notifications`) via `zbus` for in-place updates
//!   (`replaces_id`), real app icons, action buttons ("Mark as read", "Copy Code", "Decline",
//!   "Dismiss"), and two-way dismiss synchronization (closing on Linux dismisses on phone,
//!   dismissing on phone closes on Linux without echo loops).

use base64::Engine;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tracing::{info, warn};
use zbus::zvariant::Value as ZValue;

pub const TOPIC_NOTIF_SUB: &str = "Oplus_HeySynergy_PcConnect_SyncNotification_Subscriber";
pub const TOPIC_MAC: &str = "Oplus_MacConnect";

/// Outbound DataBus message to send back to the phone in response to a Linux notification action.
#[derive(Debug, Clone)]
pub struct OutboundNotifMsg {
    pub topic: &'static str,
    pub key: &'static str,
    pub value: serde_json::Value,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifAction {
    pub action_id: i64,
    pub label: String,
    pub notification_key: String,
    pub smart_reply: bool,
}

#[derive(Debug, Clone)]
pub struct CommonNotification {
    pub key: String,
    pub pkg_name: String,
    pub app_label: String,
    pub title: String,
    pub body: String,
    pub icon_b64: Option<String>,
    pub big_picture_b64: Option<String>,
    pub actions: Vec<NotifAction>,
    pub importance_level: i32,
    pub is_banner_show: bool,
    pub pinned: bool,
    pub when_time: i64,
}

#[derive(Debug, Clone)]
pub struct VerificationCodeNotif {
    pub code: String,
    pub sms_content: String,
    pub raw_obj: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct InCallNotif {
    pub id: String,
    pub number: String,
    pub name: String,
    pub call_state: i32, // 4 = ringing, 3 = answered, 10 = ended
}

#[derive(Debug, Clone)]
pub enum NotificationEvent {
    Add(CommonNotification),
    Delete { key: String },
    VerificationCode(VerificationCodeNotif),
    DeleteVerificationCode { code: String },
    InCall(InCallNotif),
}

#[derive(Debug, Clone)]
enum TrackedEntry {
    Common {
        android_key: String,
        app_label: String,
        title: String,
        body: String,
        actions: Vec<NotifAction>,
    },
    VerificationCode {
        code: String,
        raw_obj: serde_json::Value,
    },
    InCall {
        id: String,
        number: String,
    },
}

/// Summary for CLI `notifs` command.
#[derive(Debug, Clone)]
pub struct ActiveNotifSummary {
    pub dbus_id: u32,
    pub android_key: String,
    pub app_label: String,
    pub title: String,
    pub body: String,
}

struct SyncState {
    /// Android notification key (or `otp:<code>` / `call:<id>`) -> D-Bus notification ID
    key_to_dbus: HashMap<String, u32>,
    /// D-Bus notification ID -> tracked metadata for action/close callbacks
    dbus_to_entry: HashMap<u32, TrackedEntry>,
    /// D-Bus IDs we closed programmatically (phone-side delete or in-place replace)
    /// so we don't echo `HeySynergy_Notification_Consumer_Delete` back to the phone.
    passive_closes: HashSet<u32>,
    /// Cached icon directory (`~/.cache/oplus-connect-linux/icons`)
    icon_dir: PathBuf,
}

#[derive(Clone)]
pub struct NotificationManager {
    state: Arc<Mutex<SyncState>>,
    outbound_tx: mpsc::UnboundedSender<OutboundNotifMsg>,
    conn: Arc<Mutex<Option<zbus::Connection>>>,
}

impl NotificationManager {
    pub async fn new(outbound_tx: mpsc::UnboundedSender<OutboundNotifMsg>) -> Self {
        let icon_dir = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("oplus-connect-linux")
            .join("icons");
        let _ = std::fs::create_dir_all(&icon_dir);

        let state = Arc::new(Mutex::new(SyncState {
            key_to_dbus: HashMap::new(),
            dbus_to_entry: HashMap::new(),
            passive_closes: HashSet::new(),
            icon_dir,
        }));

        let conn_opt = match zbus::Connection::session().await {
            Ok(c) => {
                info!("NotificationManager: connected to session D-Bus (org.freedesktop.Notifications)");
                Some(c)
            }
            Err(e) => {
                warn!("NotificationManager: session D-Bus unavailable ({e}); falling back to log-only");
                None
            }
        };

        let mgr = Self {
            state,
            outbound_tx,
            conn: Arc::new(Mutex::new(conn_opt.clone())),
        };

        if let Some(c) = conn_opt {
            mgr.spawn_signal_listener(c);
        }

        mgr
    }

    fn spawn_signal_listener(&self, conn: zbus::Connection) {
        let state = self.state.clone();
        let outbound_tx = self.outbound_tx.clone();
        tokio::spawn(async move {
            let proxy = match zbus::Proxy::new(
                &conn,
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    warn!("NotificationManager: D-Bus proxy init failed: {e}");
                    return;
                }
            };

            let mut action_stream = match proxy.receive_signal("ActionInvoked").await {
                Ok(s) => s,
                Err(e) => {
                    warn!("NotificationManager: ActionInvoked subscribe failed: {e}");
                    return;
                }
            };
            let mut closed_stream = match proxy.receive_signal("NotificationClosed").await {
                Ok(s) => s,
                Err(e) => {
                    warn!("NotificationManager: NotificationClosed subscribe failed: {e}");
                    return;
                }
            };

            loop {
                tokio::select! {
                    Some(msg) = action_stream.next() => {
                        if let Ok((id, action_key)) = msg.body().deserialize::<(u32, String)>() {
                            handle_action_invoked(id, &action_key, &state, &outbound_tx).await;
                        }
                    }
                    Some(msg) = closed_stream.next() => {
                        if let Ok((id, reason)) = msg.body().deserialize::<(u32, u32)>() {
                            handle_notification_closed(id, reason, &state, &outbound_tx).await;
                        }
                    }
                    else => break,
                }
            }
        });
    }

    pub async fn handle_event(&self, ev: NotificationEvent) {
        match ev {
            NotificationEvent::Add(n) => self.show_common(n).await,
            NotificationEvent::Delete { key } => self.close_by_key(&key).await,
            NotificationEvent::VerificationCode(otp) => self.show_otp(otp).await,
            NotificationEvent::DeleteVerificationCode { code } => {
                self.close_by_key(&format!("otp:{code}")).await;
            }
            NotificationEvent::InCall(call) => {
                let track_key = format!("call:{}", call.id);
                if call.call_state == 4 {
                    self.show_incall(call).await;
                } else if call.call_state == 3 || call.call_state == 10 {
                    self.close_by_key(&track_key).await;
                }
            }
        }
    }

/// Read `(sync_notifications_enabled, hide_notification_details)` live from Electron's `config.json`.
fn read_electron_notif_prefs() -> (bool, bool) {
    let home = match std::env::var("HOME") {
        Ok(h) => h,
        Err(_) => return (true, false),
    };
    let path = format!("{home}/.config/oplus-connect-linux-electron/config.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(_) => return (true, false),
    };
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(j) => j,
        Err(_) => return (true, false),
    };
    let mut sync_on = true;
    let mut hide_details = v
        .get("castScreenSettings")
        .and_then(|x| x.get("isHideNotifications"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    if let Some(map) = v.get("castScreenSettingMap").and_then(|x| x.as_object()) {
        for (_dev, cfg) in map {
            if let Some(b) = cfg.get("peerNoticeOn").and_then(|x| x.as_bool()) {
                sync_on = b;
            } else if let Some(n) = cfg.get("notificationSyncAbility").and_then(|x| x.as_i64()) {
                sync_on = n != 0;
            }
            if let Some(h) = cfg.get("isHideNotifications").and_then(|x| x.as_bool()) {
                hide_details = h;
            }
        }
    }
    (sync_on, hide_details)
}

    async fn show_common(&self, n: CommonNotification) {
        let (sync_on, hide_details) = Self::read_electron_notif_prefs();
        if !sync_on {
            info!("  Notification suppressed (Sync notifications is OFF in Settings)");
            return;
        }
        let summary = if hide_details {
            n.app_label.clone()
        } else if !n.title.is_empty() && n.title != n.app_label {
            format!("{} | {}", n.app_label, n.title)
        } else {
            n.app_label.clone()
        };
        let display_body = if hide_details {
            "New notification".to_string()
        } else {
            n.body.clone()
        };

        info!(
            "*** PHONE NOTIFICATION *** [{}] {} ({} actions)",
            summary,
            n.body.lines().next().unwrap_or(""),
            n.actions.len()
        );

        let (replaces_id, icon_path, big_pic_path) = {
            let st = self.state.lock().await;
            let rep = st.key_to_dbus.get(&n.key).copied().unwrap_or(0);
            let icon = n
                .icon_b64
                .as_deref()
                .and_then(|b64| decode_cached_png(&st.icon_dir, &n.pkg_name, b64));
            let big_pic = n
                .big_picture_b64
                .as_deref()
                .and_then(|b64| decode_cached_png(&st.icon_dir, "bigpic", b64));
            (rep, icon, big_pic)
        };

        let mut actions: Vec<String> = Vec::new();
        // Default click opens/triggers on phone
        actions.push("default".to_string());
        actions.push("Open on Phone".to_string());
        for act in &n.actions {
            if !act.label.is_empty() && !act.smart_reply {
                actions.push(format!("act:{}", act.action_id));
                actions.push(act.label.clone());
            }
        }
        actions.push("dismiss".to_string());
        actions.push("Dismiss".to_string());

        let is_silent = (n.importance_level <= 3 && !n.is_banner_show) || !n.pinned;
        let urgency: u8 = if is_silent { 0 } else { 1 };

        if let Some(dbus_id) = self
            .dbus_notify(
                &n.app_label,
                replaces_id,
                icon_path.as_deref().unwrap_or("phone"),
                &summary,
                &display_body,
                &actions,
                urgency,
                if hide_details { None } else { big_pic_path.as_deref() },
                -1,
            )
            .await
        {
            let mut st = self.state.lock().await;
            if replaces_id != 0 && replaces_id != dbus_id {
                st.dbus_to_entry.remove(&replaces_id);
            }
            st.key_to_dbus.insert(n.key.clone(), dbus_id);
            st.dbus_to_entry.insert(
                dbus_id,
                TrackedEntry::Common {
                    android_key: n.key,
                    app_label: n.app_label,
                    title: n.title,
                    body: n.body,
                    actions: n.actions,
                },
            );
        }
    }

    async fn show_otp(&self, otp: VerificationCodeNotif) {
        let track_key = format!("otp:{}", otp.code);
        let summary = format!("Verification Code: {}", otp.code);
        let body = if otp.sms_content.is_empty() {
            format!("Code {} received from phone", otp.code)
        } else {
            otp.sms_content.clone()
        };
        info!("*** PHONE OTP *** {} ({})", otp.code, body);

        let replaces_id = self
            .state
            .lock()
            .await
            .key_to_dbus
            .get(&track_key)
            .copied()
            .unwrap_or(0);

        let actions = vec![
            "copy_otp".to_string(),
            format!("Copy {}", otp.code),
            "dismiss".to_string(),
            "Dismiss".to_string(),
        ];

        if let Some(dbus_id) = self
            .dbus_notify(
                "O+ Connect",
                replaces_id,
                "dialog-password",
                &summary,
                &body,
                &actions,
                1,
                None,
                15_000,
            )
            .await
        {
            let mut st = self.state.lock().await;
            st.key_to_dbus.insert(track_key, dbus_id);
            st.dbus_to_entry.insert(
                dbus_id,
                TrackedEntry::VerificationCode {
                    code: otp.code,
                    raw_obj: otp.raw_obj,
                },
            );
        }
    }

    async fn show_incall(&self, call: InCallNotif) {
        let track_key = format!("call:{}", call.id);
        let caller = if !call.name.is_empty() {
            format!("{} ({})", call.name, call.number)
        } else {
            call.number.clone()
        };
        info!("*** INCOMING PHONE CALL *** {}", caller);

        let replaces_id = self
            .state
            .lock()
            .await
            .key_to_dbus
            .get(&track_key)
            .copied()
            .unwrap_or(0);

        let actions = vec!["decline_call".to_string(), "Decline".to_string()];

        if let Some(dbus_id) = self
            .dbus_notify(
                "Phone Call",
                replaces_id,
                "call-start",
                "Incoming Call",
                &caller,
                &actions,
                2, // Critical
                None,
                30_000,
            )
            .await
        {
            let mut st = self.state.lock().await;
            st.key_to_dbus.insert(track_key, dbus_id);
            st.dbus_to_entry.insert(
                dbus_id,
                TrackedEntry::InCall {
                    id: call.id,
                    number: call.number,
                },
            );
        }
    }

    async fn close_by_key(&self, key: &str) {
        let dbus_id_opt = {
            let mut st = self.state.lock().await;
            if let Some(id) = st.key_to_dbus.remove(key) {
                st.dbus_to_entry.remove(&id);
                st.passive_closes.insert(id);
                Some(id)
            } else {
                None
            }
        };
        if let Some(id) = dbus_id_opt {
            info!("Phone dismissed notification key={key:?} -> closing Linux D-Bus id={id}");
            self.dbus_close(id).await;
        }
    }

    /// List active common notifications for the CLI `notifs` command.
    pub async fn list_active(&self) -> Vec<ActiveNotifSummary> {
        let st = self.state.lock().await;
        let mut out = Vec::new();
        for (&dbus_id, entry) in &st.dbus_to_entry {
            if let TrackedEntry::Common {
                android_key,
                app_label,
                title,
                body,
                ..
            } = entry
            {
                out.push(ActiveNotifSummary {
                    dbus_id,
                    android_key: android_key.clone(),
                    app_label: app_label.clone(),
                    title: title.clone(),
                    body: body.clone(),
                });
            }
        }
        out.sort_by_key(|x| x.dbus_id);
        out
    }

    /// Dismiss a single notification by D-Bus ID (or all if `None`) on both Linux and the phone.
    pub async fn dismiss_cli(&self, target_id: Option<u32>) {
        match target_id {
            Some(id) => {
                let key_opt = {
                    let mut st = self.state.lock().await;
                    if let Some(TrackedEntry::Common { android_key, .. }) = st.dbus_to_entry.remove(&id) {
                        st.key_to_dbus.remove(&android_key);
                        st.passive_closes.insert(id);
                        Some(android_key)
                    } else {
                        None
                    }
                };
                if let Some(key) = key_opt {
                    self.dbus_close(id).await;
                    let _ = self.outbound_tx.send(OutboundNotifMsg {
                        topic: TOPIC_NOTIF_SUB,
                        key: "HeySynergy_Notification_Consumer_Delete",
                        value: serde_json::Value::String(key.clone()),
                        label: format!("Notification_Consumer_Delete({key})"),
                    });
                } else {
                    warn!("No active notification with id={id}");
                }
            }
            None => {
                let ids: Vec<u32> = {
                    let mut st = self.state.lock().await;
                    let ids: Vec<u32> = st.dbus_to_entry.keys().copied().collect();
                    for &id in &ids {
                        st.passive_closes.insert(id);
                    }
                    st.dbus_to_entry.clear();
                    st.key_to_dbus.clear();
                    ids
                };
                for id in ids {
                    self.dbus_close(id).await;
                }
                let _ = self.outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_NOTIF_SUB,
                    key: "HeySynergy_Notification_Consumer_Delete_All",
                    value: serde_json::Value::String(String::new()),
                    label: "Notification_Consumer_Delete_All".to_string(),
                });
            }
        }
    }

    /// Send an inline reply to an active notification by D-Bus ID.
    pub async fn reply_cli(&self, target_id: u32, text: &str) {
        let key_opt = {
            let st = self.state.lock().await;
            match st.dbus_to_entry.get(&target_id) {
                Some(TrackedEntry::Common { android_key, .. }) => Some(android_key.clone()),
                _ => None,
            }
        };
        if let Some(key) = key_opt {
            let payload = serde_json::json!({
                "notificationKey": key,
                "replyContent": text,
            })
            .to_string();
            let _ = self.outbound_tx.send(OutboundNotifMsg {
                topic: TOPIC_NOTIF_SUB,
                key: "HeySynergy_Notification_Reply_Message",
                value: serde_json::Value::String(payload),
                label: format!("Notification_Reply({key})"),
            });
        } else {
            warn!("No active notification with id={target_id}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dbus_notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[String],
        urgency: u8,
        image_path: Option<&str>,
        expire_timeout: i32,
    ) -> Option<u32> {
        let conn = self.conn.lock().await.clone()?;
        let mut hints: HashMap<&str, ZValue<'_>> = HashMap::new();
        hints.insert("urgency", ZValue::U8(urgency));
        if let Some(img) = image_path {
            hints.insert("image-path", ZValue::from(img));
        }
        let action_refs: Vec<&str> = actions.iter().map(|s| s.as_str()).collect();
        match conn
            .call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    app_name,
                    replaces_id,
                    app_icon,
                    summary,
                    body,
                    action_refs,
                    hints,
                    expire_timeout,
                ),
            )
            .await
        {
            Ok(reply) => reply.body().deserialize::<u32>().ok(),
            Err(e) => {
                warn!("D-Bus Notify failed: {e}");
                None
            }
        }
    }

    async fn dbus_close(&self, id: u32) {
        if let Some(conn) = self.conn.lock().await.clone() {
            let _ = conn
                .call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "CloseNotification",
                    &(id,),
                )
                .await;
        }
    }
}

async fn handle_action_invoked(
    id: u32,
    action_key: &str,
    state: &Arc<Mutex<SyncState>>,
    outbound_tx: &mpsc::UnboundedSender<OutboundNotifMsg>,
) {
    let entry_opt = {
        let st = state.lock().await;
        st.dbus_to_entry.get(&id).cloned()
    };
    let Some(entry) = entry_opt else { return };

    match entry {
        TrackedEntry::Common { android_key, .. } => {
            if action_key == "dismiss" {
                info!("Linux notification action 'dismiss' -> deleting on phone: {android_key}");
                let _ = outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_NOTIF_SUB,
                    key: "HeySynergy_Notification_Consumer_Delete",
                    value: serde_json::Value::String(android_key),
                    label: "Notification_Consumer_Delete".to_string(),
                });
            } else if action_key == "default" {
                info!("Linux notification clicked -> notifying phone: {android_key}");
                let _ = outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_NOTIF_SUB,
                    key: "HeySynergy_Notification_Clicked",
                    value: serde_json::Value::String(android_key),
                    label: "Notification_Clicked".to_string(),
                });
            } else if let Some(act_id_str) = action_key.strip_prefix("act:") {
                if let Ok(action_id) = act_id_str.parse::<i64>() {
                    info!("Linux notification action {action_id} clicked -> {android_key}");
                    let payload = serde_json::json!({
                        "notificationKey": android_key,
                        "actionId": action_id,
                    })
                    .to_string();
                    let _ = outbound_tx.send(OutboundNotifMsg {
                        topic: TOPIC_NOTIF_SUB,
                        key: "HeySynergy_Notification_Action_Clicked",
                        value: serde_json::Value::String(payload),
                        label: format!("Notification_Action_Clicked({action_id})"),
                    });
                }
            }
        }
        TrackedEntry::VerificationCode { code, raw_obj } => {
            if action_key == "copy_otp" {
                info!("OTP action 'copy_otp' -> copying {code} to Wayland clipboard");
                let _ = std::process::Command::new("wl-copy")
                    .arg("--")
                    .arg(&code)
                    .spawn();
            }
            let _ = outbound_tx.send(OutboundNotifMsg {
                topic: TOPIC_MAC,
                key: "PcClickVerificationCode",
                value: raw_obj,
                label: format!("PcClickVerificationCode({code})"),
            });
        }
        TrackedEntry::InCall { id: call_id, number } => {
            if action_key == "decline_call" {
                info!("Incoming call declined -> sending incallui_reply(reject) to phone");
                let _ = outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_MAC,
                    key: "incallui_reply",
                    value: serde_json::json!({
                        "id": call_id,
                        "number": number,
                        "actionType": 1,
                        "msg": ""
                    }),
                    label: "incallui_reply(reject)".to_string(),
                });
            }
        }
    }
}

async fn handle_notification_closed(
    id: u32,
    reason: u32,
    state: &Arc<Mutex<SyncState>>,
    outbound_tx: &mpsc::UnboundedSender<OutboundNotifMsg>,
) {
    let (was_passive, entry_opt) = {
        let mut st = state.lock().await;
        let passive = st.passive_closes.remove(&id);
        let entry = st.dbus_to_entry.remove(&id);
        if let Some(ref e) = entry {
            let k = match e {
                TrackedEntry::Common { android_key, .. } => android_key.clone(),
                TrackedEntry::VerificationCode { code, .. } => format!("otp:{code}"),
                TrackedEntry::InCall { id: cid, .. } => format!("call:{cid}"),
            };
            if st.key_to_dbus.get(&k) == Some(&id) {
                st.key_to_dbus.remove(&k);
            }
        }
        (passive, entry)
    };

    // Per freedesktop spec: reason 1 = expired, 2 = dismissed by user, 3 = closed by CloseNotification, 4 = undefined.
    // Only propagate user-initiated dismissals (reason == 2) when NOT a passive close!
    if was_passive || reason != 2 {
        return;
    }

    if let Some(entry) = entry_opt {
        match entry {
            TrackedEntry::Common { android_key, .. } => {
                info!("User dismissed Linux notification id={id} -> dismissing on phone: {android_key}");
                let _ = outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_NOTIF_SUB,
                    key: "HeySynergy_Notification_Consumer_Delete",
                    value: serde_json::Value::String(android_key),
                    label: "Notification_Consumer_Delete".to_string(),
                });
            }
            TrackedEntry::VerificationCode { code, raw_obj } => {
                let _ = outbound_tx.send(OutboundNotifMsg {
                    topic: TOPIC_MAC,
                    key: "PcClickVerificationCode",
                    value: raw_obj,
                    label: format!("PcClickVerificationCode({code})"),
                });
            }
            TrackedEntry::InCall { .. } => {}
        }
    }
}

fn decode_cached_png(icon_dir: &PathBuf, prefix: &str, b64: &str) -> Option<String> {
    let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .ok()?;
    if bytes.len() < 16 {
        return None;
    }
    let hash = Sha256::digest(&bytes);
    let short_hash = hex::encode(&hash[..8]);
    let safe_prefix: String = prefix
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' { c } else { '_' })
        .collect();
    let path = icon_dir.join(format!("{safe_prefix}_{short_hash}.png"));
    if !path.exists() {
        let _ = std::fs::write(&path, &bytes);
    }
    path.to_str().map(|s| s.to_string())
}

/// Parse a `DbsMessage` JSON string into a `NotificationEvent` (matching macOS `notification_sync`).
pub fn parse_notification_event(dbs_json: &str) -> Option<NotificationEvent> {
    let root: serde_json::Value = serde_json::from_str(dbs_json).ok()?;
    if root.get("dbs_msg_type").and_then(|v| v.as_str()) != Some("msg_normal_topic_data") {
        return None;
    }
    let payload_val = root.get("dbs_msg_payload")?;
    let inner: serde_json::Value = match payload_val {
        serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
        obj => obj.clone(),
    };
    let msg_key = inner.get("key").and_then(|v| v.as_str())?;
    let val_field = inner.get("value")?;

    match msg_key {
        "HeySynergy_Notification_Add" => {
            let val_obj: serde_json::Value = match val_field {
                serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
                obj => obj.clone(),
            };

            // macOS ignore rules (`const O = [...]`):
            if val_obj.get("isVerification").and_then(|v| v.as_bool()).unwrap_or(false) {
                return None;
            }
            if val_obj.get("onGoing").and_then(|v| v.as_bool()).unwrap_or(false) {
                return None;
            }
            let pkg_name = val_obj.get("pkgName").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if pkg_name == "android" {
                return None;
            }
            if val_obj.get("isCustomContent").and_then(|v| v.as_bool()).unwrap_or(false) {
                return None;
            }

            let contracted_content = val_obj
                .pointer("/contractedChild/contractedContent")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let big_text = val_obj
                .pointer("/expandedChild/bigTextStyleState/bitText")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let inbox_lines: Vec<String> = val_obj
                .pointer("/expandedChild/inboxStyleState/inboxLines")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();

            let body = if !big_text.is_empty() {
                big_text
            } else if !inbox_lines.is_empty() {
                inbox_lines.join("\n")
            } else {
                contracted_content
            };

            if body.is_empty() {
                return None;
            }

            let app_label = val_obj
                .pointer("/headerView/label")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(if pkg_name.is_empty() { "Phone" } else { &pkg_name })
                .to_string();

            let title = val_obj
                .pointer("/contractedChild/contractedTitle")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    val_obj
                        .pointer("/expandedChild/bigTextStyleState/expandedTitle")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("")
                .to_string();

            let key = val_obj
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let large_icon = val_obj
                .pointer("/contractedChild/largeIconByteStr")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let small_icon = val_obj
                .pointer("/headerView/smallIconByteStr")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let icon_b64 = large_icon.or(small_icon);

            let big_picture_b64 = val_obj
                .pointer("/expandedChild/bigPictureStyleState/bigPictureByteStr")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());

            let actions: Vec<NotifAction> = val_obj
                .pointer("/expandedChild/icdfActions")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| {
                            let label = a.get("label")?.as_str()?.to_string();
                            let action_id = a.get("actionId")?.as_i64()?;
                            let notification_key = a
                                .get("notificationKey")
                                .and_then(|v| v.as_str())
                                .unwrap_or(&key)
                                .to_string();
                            let smart_reply = a
                                .get("smartReply")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            Some(NotifAction {
                                action_id,
                                label,
                                notification_key,
                                smart_reply,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let importance_level = val_obj
                .get("importanceLevel")
                .and_then(|v| v.as_i64())
                .unwrap_or(3) as i32;
            let is_banner_show = val_obj
                .get("isBannerShow")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pinned = val_obj
                .get("pinned")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let when_time = val_obj
                .pointer("/headerView/whenTime")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);

            Some(NotificationEvent::Add(CommonNotification {
                key,
                pkg_name,
                app_label,
                title,
                body,
                icon_b64,
                big_picture_b64,
                actions,
                importance_level,
                is_banner_show,
                pinned,
                when_time,
            }))
        }
        "HeySynergy_Notification_Delete" => {
            let key = match val_field {
                serde_json::Value::String(s) => {
                    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(s) {
                        obj.get("key")
                            .and_then(|v| v.as_str())
                            .unwrap_or(s)
                            .to_string()
                    } else {
                        s.clone()
                    }
                }
                obj => obj.get("key").and_then(|v| v.as_str())?.to_string(),
            };
            if key.is_empty() {
                None
            } else {
                Some(NotificationEvent::Delete { key })
            }
        }
        "VerificationCode" => {
            let val_obj: serde_json::Value = match val_field {
                serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
                obj => obj.clone(),
            };
            let code = val_obj
                .get("verification_code")
                .or_else(|| val_obj.get("verificationCode"))
                .or_else(|| val_obj.get("code"))
                .and_then(|v| v.as_str())?
                .to_string();
            if code.is_empty() {
                return None;
            }
            let sms_content = val_obj
                .get("sms_content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(NotificationEvent::VerificationCode(VerificationCodeNotif {
                code,
                sms_content,
                raw_obj: val_obj,
            }))
        }
        "DeleteVerificationCode" => {
            let val_obj: serde_json::Value = match val_field {
                serde_json::Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| serde_json::Value::String(s.clone())),
                obj => obj.clone(),
            };
            let code = val_obj
                .get("verification_code")
                .and_then(|v| v.as_str())
                .or_else(|| val_obj.as_str())?
                .to_string();
            Some(NotificationEvent::DeleteVerificationCode { code })
        }
        "incallui_info" => {
            let val_obj: serde_json::Value = match val_field {
                serde_json::Value::String(s) => serde_json::from_str(s).ok()?,
                obj => obj.clone(),
            };
            let id = val_obj
                .get("id")
                .map(|v| v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()))
                .unwrap_or_default();
            let number = val_obj
                .get("number")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = val_obj
                .get("name")
                .or_else(|| val_obj.get("contactName"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let call_state = val_obj.get("callState").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            Some(NotificationEvent::InCall(InCallNotif {
                id,
                number,
                name,
                call_state,
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_dbs(key: &str, value: serde_json::Value) -> String {
        let inner = serde_json::json!({
            "key": key,
            "value": value,
        })
        .to_string();
        serde_json::json!({
            "dbs_msg_type": "msg_normal_topic_data",
            "dbs_msg_payload": inner,
        })
        .to_string()
    }

    #[test]
    fn parses_live_coloros17_notification_with_actions() {
        let notif_val = serde_json::json!({
            "contractedChild": {
                "contractedContent": "Release: VDBackup v1.26",
                "contractedTitle": "Yuri Archives",
                "largeIconByteStr": "",
                "progress": { "indeterminate": false, "max": 0, "value": 0 }
            },
            "expandedChild": {
                "bigTextStyleState": { "bitText": "" },
                "icdfActions": [{
                    "actionId": 0,
                    "iconByteStr": "",
                    "label": "Mark as read",
                    "notificationKey": "0|com.radolyn.ayugram|1644709906|null|10539",
                    "smartReply": false
                }],
                "inboxStyleState": { "inboxLines": [] }
            },
            "headerView": {
                "label": "AyuGram",
                "smallIconByteStr": "iVBORw0KGgo=",
                "whenTime": 1797211681117i64
            },
            "importanceLevel": 4,
            "isBannerShow": true,
            "isCustomContent": false,
            "isVerification": false,
            "key": "0|com.radolyn.ayugram|1644709906|null|10539",
            "onGoing": false,
            "pinned": true,
            "pkgName": "com.radolyn.ayugram"
        })
        .to_string();

        let dbs = wrap_dbs("HeySynergy_Notification_Add", serde_json::Value::String(notif_val));
        let ev = parse_notification_event(&dbs).expect("should parse");
        match ev {
            NotificationEvent::Add(n) => {
                assert_eq!(n.app_label, "AyuGram");
                assert_eq!(n.title, "Yuri Archives");
                assert_eq!(n.body, "Release: VDBackup v1.26");
                assert_eq!(n.actions.len(), 1);
                assert_eq!(n.actions[0].label, "Mark as read");
                assert_eq!(n.actions[0].action_id, 0);
            }
            _ => panic!("expected Add"),
        }
    }

    #[test]
    fn filters_android_system_and_ongoing_like_macos() {
        let sys_val = serde_json::json!({
            "contractedChild": { "contractedContent": "Tap to open", "contractedTitle": "Vector loaded" },
            "headerView": { "label": "Android System" },
            "pkgName": "android",
            "onGoing": false,
            "isCustomContent": false,
            "isVerification": false
        })
        .to_string();
        assert!(parse_notification_event(&wrap_dbs("HeySynergy_Notification_Add", serde_json::Value::String(sys_val))).is_none());

        let ongoing_val = serde_json::json!({
            "contractedChild": { "contractedContent": "Playing music", "contractedTitle": "Spotify" },
            "headerView": { "label": "Spotify" },
            "pkgName": "com.spotify.music",
            "onGoing": true
        })
        .to_string();
        assert!(parse_notification_event(&wrap_dbs("HeySynergy_Notification_Add", serde_json::Value::String(ongoing_val))).is_none());
    }

    #[test]
    fn parses_delete_and_otp_events() {
        let del = wrap_dbs(
            "HeySynergy_Notification_Delete",
            serde_json::Value::String("0|com.radolyn.ayugram|1644709906|null|10539".to_string()),
        );
        match parse_notification_event(&del) {
            Some(NotificationEvent::Delete { key }) => {
                assert_eq!(key, "0|com.radolyn.ayugram|1644709906|null|10539");
            }
            other => panic!("unexpected {other:?}"),
        }

        let otp = wrap_dbs(
            "VerificationCode",
            serde_json::json!({
                "verification_code": "849201",
                "sms_content": "Your login code is 849201"
            }),
        );
        match parse_notification_event(&otp) {
            Some(NotificationEvent::VerificationCode(v)) => {
                assert_eq!(v.code, "849201");
                assert_eq!(v.sms_content, "Your login code is 849201");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
