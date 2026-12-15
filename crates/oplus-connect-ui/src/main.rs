//! O+ Connect for Linux — 1:1 macOS-styled Native GTK4 + Libadwaita + WebKitGTK + GStreamer App

mod account;

use account::{AccountBrand, SavedAccount};
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use gstreamer_video as gst_video;
use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use webkit6::prelude::*;

static NEXT_CAST_WIN_TOKEN: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static FRAME_WAKE_HANDLERS: RefCell<HashMap<u64, Box<dyn FnMut() -> bool>>> =
        RefCell::new(HashMap::new());
}

fn dispatch_cast_frame_wake(token: u64) {
    let cb = FRAME_WAKE_HANDLERS.with(|m| m.borrow_mut().remove(&token));
    if let Some(mut cb) = cb {
        if cb() {
            FRAME_WAKE_HANDLERS.with(|m| {
                m.borrow_mut().insert(token, cb);
            });
        }
    }
}

const CTRL_SOCK: &str = "/tmp/oplus-connectd.sock";
const VIDEO_SOCK: &str = "/tmp/oplus-connectd-video.sock";
const APP_CSS: &str = include_str!("style.css");

/// Zero-copy GPU-accelerated `gdk::Paintable` wrapper that rotates a `gdk::Texture`
/// by 0° / -90° / 180° / +90° via GTK4's GSK GPU transform (0% CPU overhead at 60fps UHD).
mod rotated_paintable {
    use gtk4 as gtk;
    use gtk4::gdk;
    use gtk4::glib;
    use gtk4::graphene;
    use gtk4::prelude::*;
    use gtk4::subclass::prelude::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    pub struct RotatedPaintableImp {
        pub tex: RefCell<Option<gdk::Texture>>,
        pub rot: Cell<i32>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RotatedPaintableImp {
        const NAME: &'static str = "OplusRotatedPaintable";
        type Type = super::RotatedPaintable;
        type Interfaces = (gdk::Paintable,);
    }

    impl ObjectImpl for RotatedPaintableImp {}

    impl PaintableImpl for RotatedPaintableImp {
        fn snapshot(&self, snapshot: &gdk::Snapshot, width: f64, height: f64) {
            if let Some(ref tex) = *self.tex.borrow() {
                let rot = self.rot.get();
                if rot == 0 {
                    tex.snapshot(snapshot, width, height);
                    return;
                }
                if let Some(snap) = snapshot.downcast_ref::<gtk::Snapshot>() {
                    snap.save();
                    snap.translate(&graphene::Point::new(
                        (width * 0.5) as f32,
                        (height * 0.5) as f32,
                    ));
                    let angle = match rot {
                        1 => -90.0f32,
                        2 => 180.0f32,
                        3 => 90.0f32,
                        _ => 0.0f32,
                    };
                    snap.rotate(angle);
                    let (dw, dh) = if rot == 1 || rot == 3 {
                        (height, width)
                    } else {
                        (width, height)
                    };
                    snap.translate(&graphene::Point::new(
                        (-dw * 0.5) as f32,
                        (-dh * 0.5) as f32,
                    ));
                    tex.snapshot(snapshot, dw, dh);
                    snap.restore();
                } else {
                    tex.snapshot(snapshot, width, height);
                }
            }
        }

        fn intrinsic_width(&self) -> i32 {
            if let Some(ref tex) = *self.tex.borrow() {
                let r = self.rot.get();
                if r == 1 || r == 3 {
                    tex.height()
                } else {
                    tex.width()
                }
            } else {
                0
            }
        }

        fn intrinsic_height(&self) -> i32 {
            if let Some(ref tex) = *self.tex.borrow() {
                let r = self.rot.get();
                if r == 1 || r == 3 {
                    tex.width()
                } else {
                    tex.height()
                }
            } else {
                0
            }
        }
    }
}

glib::wrapper! {
    pub struct RotatedPaintable(ObjectSubclass<rotated_paintable::RotatedPaintableImp>)
        @implements gdk::Paintable;
}

impl RotatedPaintable {
    pub fn new() -> Self {
        glib::Object::builder().build()
    }

    pub fn set_frame(&self, tex: gdk::Texture, rot: i32) {
        let imp = gtk::subclass::prelude::ObjectSubclassIsExt::imp(self);
        let prev_rot = imp.rot.replace(rot);
        let prev_size = imp.tex.borrow().as_ref().map(|t| (t.width(), t.height()));
        let new_size = (tex.width(), tex.height());
        *imp.tex.borrow_mut() = Some(tex);
        if prev_rot != rot || prev_size != Some(new_size) {
            self.invalidate_size();
        }
        self.invalidate_contents();
    }
}

fn send_daemon_cmd(cmd: &str) -> Result<(), String> {
    let mut stream = UnixStream::connect(CTRL_SOCK)
        .map_err(|e| format!("Cannot connect to {CTRL_SOCK} (is oplus-connectd running?): {e}"))?;
    stream
        .write_all(format!("{cmd}\n").as_bytes())
        .map_err(|e| format!("Write error: {e}"))?;
    let _ = stream.flush();
    Ok(())
}

fn read_paired_device_label() -> (String, String) {
    let home = std::env::var("HOME").unwrap_or_default();
    let path = format!("{home}/.config/oplus-connect-linux/paired_devices.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
            let entry = v
                .as_array()
                .and_then(|a| a.first())
                .or_else(|| v.as_object().and_then(|o| o.values().next()));
            if let Some(first) = entry {
                let name = first
                    .get("device_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("ColorOS Phone")
                    .to_string();
                let ip = first
                    .get("last_ip")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                return (name, ip);
            }
        }
    }
    ("ColorOS 17 Phone".to_string(), String::new())
}

struct VideoFrame {
    width: i32,
    height: i32,
    stride: usize,
    bytes: glib::Bytes,
}

/// Open the official OPPO / OnePlus Account Sign-In modal using embedded WebKitGTK 6.0.
fn open_account_login_dialog(
    parent: &adw::ApplicationWindow,
    on_signed_in: Rc<dyn Fn(SavedAccount)>,
) {
    let dialog = adw::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Sign in with OPPO Account")
        .default_width(540)
        .default_height(660)
        .build();

    let vbox = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let header = adw::HeaderBar::new();

    let brand_dd = gtk::DropDown::from_strings(&["OPPO Global", "OPPO China", "OnePlus Global"]);
    brand_dd.set_selected(0);
    header.pack_start(&brand_dd);
    vbox.append(&header);

    let status_lbl = gtk::Label::new(Some("Sign in with QR code or password to unlock OPPO Account features"));
    status_lbl.add_css_class("oplus-dim");
    status_lbl.set_margin_top(6);
    status_lbl.set_margin_bottom(6);
    vbox.append(&status_lbl);

    let webview = webkit6::WebView::new();
    webview.set_vexpand(true);
    webview.set_hexpand(true);
    vbox.append(&webview);

    let current_brand = Rc::new(Cell::new(AccountBrand::OppoGlobal));
    let load_brand = {
        let wv = webview.clone();
        let cb = current_brand.clone();
        move |brand: AccountBrand| {
            cb.set(brand);
            if brand == AccountBrand::OppoChina {
                wv.load_uri("https://pcassistant-account-cn.oppo.com/html/newIndex.html?lang=en-US");
            } else {
                wv.load_html(&brand.login_html(), Some("https://id.heytap.com/"));
            }
        }
    };
    load_brand(AccountBrand::OppoGlobal);

    {
        let lb = load_brand.clone();
        brand_dd.connect_selected_notify(move |dd| {
            let b = match dd.selected() {
                1 => AccountBrand::OppoChina,
                2 => AccountBrand::OnePlusGlobal,
                _ => AccountBrand::OppoGlobal,
            };
            lb(b);
        });
    }

    // Intercept navigation to `logonBack.html?code=...`
    let handled = Rc::new(Cell::new(false));
    {
        let dlg = dialog.clone();
        let st = status_lbl.clone();
        let cb = current_brand.clone();
        let h = handled.clone();
        let on_ok = on_signed_in.clone();
        webview.connect_uri_notify(move |wv| {
            if h.get() {
                return;
            }
            if let Some(uri) = wv.uri() {
                let uri_str = uri.as_str();
                if uri_str.contains("logonBack.html") {
                    if uri_str.contains("cancel=1") {
                        dlg.close();
                        return;
                    }
                    if let Some(code) = account::extract_oauth_code(uri_str) {
                        h.set(true);
                        st.set_text("Completing OPPO Account sign-in…");
                        let brand = cb.get();
                        let (tx, rx) = std::sync::mpsc::channel();
                        std::thread::spawn(move || {
                            let res = account::complete_oauth_login(brand, &code);
                            let _ = tx.send(res);
                        });
                        let dlg2 = dlg.clone();
                        let st2 = st.clone();
                        let on_ok2 = on_ok.clone();
                        glib::timeout_add_local(Duration::from_millis(50), move || {
                            match rx.try_recv() {
                                Ok(Ok(saved)) => {
                                    on_ok2(saved);
                                    dlg2.close();
                                    glib::ControlFlow::Break
                                }
                                Ok(Err(e)) => {
                                    st2.set_text(&format!("Sign-in failed: {e}"));
                                    glib::ControlFlow::Break
                                }
                                Err(std::sync::mpsc::TryRecvError::Empty) => {
                                    glib::ControlFlow::Continue
                                }
                                Err(_) => glib::ControlFlow::Break,
                            }
                        });
                    }
                }
            }
        });
    }

    dialog.set_content(Some(&vbox));
    dialog.present();
}

const SVG_MAC_CLOSE: &[u8] = include_bytes!("../assets/macos-cast/close.svg");
const SVG_MAC_CLOSE_HOVER: &[u8] = include_bytes!("../assets/macos-cast/close_hover.svg");
const SVG_MAC_MIN: &[u8] = include_bytes!("../assets/macos-cast/min.svg");
const SVG_MAC_MIN_HOVER: &[u8] = include_bytes!("../assets/macos-cast/min_hover.svg");
const SVG_MAC_MAX: &[u8] = include_bytes!("../assets/macos-cast/max.svg");
const SVG_MAC_MAX_HOVER: &[u8] = include_bytes!("../assets/macos-cast/max_hover.svg");
const SVG_MAC_BACK: &[u8] = include_bytes!("../assets/macos-cast/back_dark.svg");
const SVG_MAC_HOME: &[u8] = include_bytes!("../assets/macos-cast/home_dark.svg");
const SVG_MAC_LIST: &[u8] = include_bytes!("../assets/macos-cast/list_dark.svg");
const SVG_MAC_PIN: &[u8] = include_bytes!("../assets/macos-cast/pin_dark.svg");
const SVG_MAC_UNPIN: &[u8] = include_bytes!("../assets/macos-cast/unpin_dark.svg");
const SVG_MAC_SHOT: &[u8] = include_bytes!("../assets/macos-cast/screenshot_dark.svg");
const SVG_MAC_LOCK: &[u8] = include_bytes!("../assets/macos-cast/lock.svg");
const SVG_MAC_DRAG: &[u8] = include_bytes!("../assets/macos-cast/drag.svg");
const PNG_MAC_LOADING: &[u8] = include_bytes!("../assets/macos-cast/loading.png");

fn svg_texture(bytes: &'static [u8]) -> Option<gdk::Texture> {
    gdk::Texture::from_bytes(&glib::Bytes::from_static(bytes)).ok()
}

fn svg_image(bytes: &'static [u8], px: i32) -> gtk::Image {
    let img = if let Some(tex) = svg_texture(bytes) {
        gtk::Image::from_paintable(Some(&tex))
    } else {
        gtk::Image::new()
    };
    img.set_pixel_size(px);
    img
}

/// Sleek macOS `手机投屏.app`-style floating phone window:
/// - Authentic `MainWindowTitleBar` with left macOS traffic lights, centered title, and right tools
/// - Auto-hiding floating dark bottom nav pill (`Back / Home / Recents`)
/// - Official `LockWgt` privacy cover and `DragFileMask` drop overlay
fn open_cast_window(app: &adw::Application, title: &str, component: &str, cid: u32) {
    let cmd = if component.is_empty() {
        format!("cast --cid {cid}")
    } else {
        format!("cast --cid {cid} {component}")
    };
    if let Err(e) = send_daemon_cmd(&cmd) {
        eprintln!("Failed to start cast: {e}");
        return;
    }

    let win = adw::Window::builder()
        .application(app)
        .title(title)
        .default_width(407)
        .default_height(950)
        .css_classes(["oplus-cast-window"])
        .build();

    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);

    // Authentic macOS `MainWindowTitleBar::setupMacUI()` (36px draggable WindowHandle)
    let titlebar_handle = gtk::WindowHandle::new();
    let titlebar = gtk::CenterBox::new();
    titlebar.add_css_class("macos-cast-titlebar");

    // Left: macOS traffic lights (Close #FF5F57, Minimize #FEBC2E, Fullscreen #28C840)
    let traffic_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    traffic_box.add_css_class("macos-traffic-group");
    traffic_box.set_valign(gtk::Align::Center);

    let close_img = svg_image(SVG_MAC_CLOSE, 12);
    let min_img = svg_image(SVG_MAC_MIN, 12);
    let max_img = svg_image(SVG_MAC_MAX, 12);

    let close_btn = gtk::Button::builder()
        .child(&close_img)
        .tooltip_text("Close")
        .css_classes(["macos-traffic-btn"])
        .build();
    {
        let w = win.clone();
        close_btn.connect_clicked(move |_| w.close());
    }
    let min_btn = gtk::Button::builder()
        .child(&min_img)
        .tooltip_text("Minimize")
        .css_classes(["macos-traffic-btn"])
        .build();
    {
        let w = win.clone();
        min_btn.connect_clicked(move |_| w.minimize());
    }
    let max_btn = gtk::Button::builder()
        .child(&max_img)
        .tooltip_text("Toggle Fullscreen")
        .css_classes(["macos-traffic-btn"])
        .build();
    {
        let w = win.clone();
        max_btn.connect_clicked(move |_| {
            if w.is_fullscreen() {
                w.unfullscreen();
            } else {
                w.fullscreen();
            }
        });
    }
    traffic_box.append(&close_btn);
    traffic_box.append(&min_btn);
    traffic_box.append(&max_btn);

    {
        let hover_ctrl = gtk::EventControllerMotion::new();
        let ci = close_img.clone();
        let mi = min_img.clone();
        let xi = max_img.clone();
        hover_ctrl.connect_enter(move |_, _, _| {
            if let Some(t) = svg_texture(SVG_MAC_CLOSE_HOVER) {
                ci.set_paintable(Some(&t));
            }
            if let Some(t) = svg_texture(SVG_MAC_MIN_HOVER) {
                mi.set_paintable(Some(&t));
            }
            if let Some(t) = svg_texture(SVG_MAC_MAX_HOVER) {
                xi.set_paintable(Some(&t));
            }
        });
        let ci2 = close_img.clone();
        let mi2 = min_img.clone();
        let xi2 = max_img.clone();
        hover_ctrl.connect_leave(move |_| {
            if let Some(t) = svg_texture(SVG_MAC_CLOSE) {
                ci2.set_paintable(Some(&t));
            }
            if let Some(t) = svg_texture(SVG_MAC_MIN) {
                mi2.set_paintable(Some(&t));
            }
            if let Some(t) = svg_texture(SVG_MAC_MAX) {
                xi2.set_paintable(Some(&t));
            }
        });
        traffic_box.add_controller(hover_ctrl);
    }
    titlebar.set_start_widget(Some(&traffic_box));

    // Center: Clean truncated device/app title
    let title_label = gtk::Label::new(Some(title));
    title_label.add_css_class("macos-cast-title");
    title_label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    title_label.set_max_width_chars(24);
    titlebar.set_center_widget(Some(&title_label));

    // Right: Screenshot, Pin, and compact Controls popover (Audio / Rotate / Game Keymap)
    let right_tools = gtk::Box::new(gtk::Orientation::Horizontal, 2);
    right_tools.set_valign(gtk::Align::Center);

    let popover_box = gtk::Box::new(gtk::Orientation::Vertical, 8);
    popover_box.add_css_class("macos-tool-popover");

    let audio_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let audio_lbl = gtk::Label::new(Some("Audio"));
    audio_lbl.set_hexpand(true);
    audio_lbl.set_xalign(0.0);
    let audio_dd = gtk::DropDown::from_strings(&["PC", "Phone", "Both"]);
    audio_dd.set_tooltip_text(Some("Audio output: PC / Phone / Both"));
    let read_audio_idx = || -> u32 {
        match std::fs::read_to_string("/tmp/oplus-connect-audio-mode.flag")
            .unwrap_or_default()
            .trim()
        {
            "phone" => 1,
            "both" => 2,
            _ => 0,
        }
    };
    audio_dd.set_selected(read_audio_idx());
    let syncing_audio = Rc::new(Cell::new(false));
    {
        let syncing = syncing_audio.clone();
        audio_dd.connect_selected_notify(move |dd| {
            if syncing.get() {
                return;
            }
            let (flag, cmd) = match dd.selected() {
                1 => ("phone", "audio phone"),
                2 => ("both", "audio both"),
                _ => ("pc", "audio pc"),
            };
            let _ = std::fs::write("/tmp/oplus-connect-audio-mode.flag", flag);
            let _ = send_daemon_cmd(cmd);
        });
    }
    {
        let dd_sync = audio_dd.clone();
        let syncing = syncing_audio.clone();
        let win_weak = win.downgrade();
        glib::timeout_add_local(std::time::Duration::from_millis(400), move || {
            if win_weak.upgrade().is_none() {
                return glib::ControlFlow::Break;
            }
            let desired = read_audio_idx();
            if dd_sync.selected() != desired {
                syncing.set(true);
                dd_sync.set_selected(desired);
                syncing.set(false);
            }
            glib::ControlFlow::Continue
        });
    }
    audio_row.append(&audio_lbl);
    audio_row.append(&audio_dd);
    popover_box.append(&audio_row);

    let tools_popover = gtk::Popover::new();
    tools_popover.set_child(Some(&popover_box));
    let more_btn = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .popover(&tools_popover)
        .tooltip_text("Audio, Rotate & Game Keymap")
        .css_classes(["macos-cast-tool-btn"])
        .build();

    titlebar.set_end_widget(Some(&right_tools));
    titlebar_handle.set_child(Some(&titlebar));
    root.append(&titlebar_handle);

    // Directly touchable phone screen canvas (GPU-rotated via `RotatedPaintable`)
    let picture = gtk::Picture::new();
    let gpu_paintable = RotatedPaintable::new();
    picture.set_paintable(Some(&gpu_paintable));
    picture.set_can_shrink(true);
    picture.set_content_fit(gtk::ContentFit::Contain);
    picture.set_vexpand(true);
    picture.set_hexpand(true);
    picture.set_cursor_from_name(Some("pointer"));

    let frame_w = Rc::new(Cell::new(1220i32));
    let frame_h = Rc::new(Cell::new(2712i32));

    let map_coords = {
        let pic = picture.clone();
        let fw = frame_w.clone();
        let fh = frame_h.clone();
        move |wx: f64, wy: f64| -> Option<(u32, u32, u16, u16)> {
            let alloc_w = pic.width() as f64;
            let alloc_h = pic.height() as f64;
            let pw = fw.get() as f64;
            let ph = fh.get() as f64;
            if alloc_w <= 1.0 || alloc_h <= 1.0 || pw <= 1.0 || ph <= 1.0 {
                return None;
            }
            let scale = (alloc_w / pw).min(alloc_h / ph);
            let disp_w = pw * scale;
            let disp_h = ph * scale;
            let off_x = (alloc_w - disp_w) * 0.5;
            let off_y = (alloc_h - disp_h) * 0.5;
            let nx = ((wx - off_x) / disp_w).clamp(0.0, 1.0);
            let ny = ((wy - off_y) / disp_h).clamp(0.0, 1.0);
            Some((
                (nx * pw) as u32,
                (ny * ph) as u32,
                fw.get() as u16,
                fh.get() as u16,
            ))
        }
    };

    // Native Wayland/GTK4 Touchscreen controller (single-finger tap/swipe + multi-finger pinch-to-zoom)
    {
        let map = map_coords.clone();
        let pic_ref = picture.clone();
        let win_ref = win.clone();
        let touches: Rc<std::cell::RefCell<Vec<(gdk::EventSequence, u32, u32, u32)>>> =
            Rc::new(std::cell::RefCell::new(Vec::new()));
        let touch_ctrl = gtk::EventControllerLegacy::new();
        touch_ctrl.set_propagation_phase(gtk::PropagationPhase::Capture);
        touch_ctrl.connect_event(move |_, ev| {
            let et = ev.event_type();
            if !matches!(
                et,
                gdk::EventType::TouchBegin
                    | gdk::EventType::TouchUpdate
                    | gdk::EventType::TouchEnd
                    | gdk::EventType::TouchCancel
            ) {
                return glib::Propagation::Proceed;
            }
            let seq = ev.event_sequence();
            let Some((sx, sy)) = ev.position() else {
                return glib::Propagation::Stop;
            };
            let local_pt = win_ref
                .compute_point(&pic_ref, &gtk::graphene::Point::new(sx as f32, sy as f32))
                .unwrap_or_else(|| gtk::graphene::Point::new(sx as f32, sy as f32));
            let Some((px, py, w, h)) = map(local_pt.x() as f64, local_pt.y() as f64) else {
                return glib::Propagation::Stop;
            };

            let mut list = touches.borrow_mut();
            let send_mtouch = |action: u32, ptrs: &[(gdk::EventSequence, u32, u32, u32)]| {
                let mut cmd = format!("mtouch {action} {w} {h} {cid}");
                for &(_, pid, x, y) in ptrs {
                    cmd.push_str(&format!(" {pid},{x},{y}"));
                }
                let _ = send_daemon_cmd(&cmd);
            };

            match et {
                gdk::EventType::TouchBegin => {
                    if let Some(pos) = list.iter().position(|(s, ..)| *s == seq) {
                        list[pos].2 = px;
                        list[pos].3 = py;
                    } else {
                        let pid = (0u32..10)
                            .find(|id| !list.iter().any(|(_, p, ..)| p == id))
                            .unwrap_or(list.len() as u32);
                        list.push((seq, pid, px, py));
                    }
                    let idx = list.len() - 1;
                    let action = if list.len() == 1 { 0u32 } else { ((idx as u32) << 8) | 5 };
                    send_mtouch(action, &list);
                }
                gdk::EventType::TouchUpdate => {
                    if let Some(pos) = list.iter().position(|(s, ..)| *s == seq) {
                        list[pos].2 = px;
                        list[pos].3 = py;
                        send_mtouch(2u32, &list);
                    }
                }
                gdk::EventType::TouchEnd | gdk::EventType::TouchCancel => {
                    if let Some(pos) = list.iter().position(|(s, ..)| *s == seq) {
                        list[pos].2 = px;
                        list[pos].3 = py;
                        let action = if list.len() == 1 { 1u32 } else { ((pos as u32) << 8) | 6 };
                        send_mtouch(action, &list);
                        list.remove(pos);
                    }
                }
                _ => {}
            }
            glib::Propagation::Stop
        });
        picture.add_controller(touch_ctrl);
    }

    // Mouse fallback: press, drag/swipe, release
    let dragging = Rc::new(Cell::new(false));
    let click = gtk::GestureClick::new();
    click.set_button(1);
    {
        let map = map_coords.clone();
        let drag = dragging.clone();
        click.connect_pressed(move |_, _, x, y| {
            drag.set(true);
            if let Some((px, py, w, h)) = map(x, y) {
                let _ = send_daemon_cmd(&format!("touch down {px} {py} {w} {h} {cid}"));
            }
        });
    }
    {
        let map = map_coords.clone();
        let drag = dragging.clone();
        click.connect_released(move |_, _, x, y| {
            drag.set(false);
            if let Some((px, py, w, h)) = map(x, y) {
                let _ = send_daemon_cmd(&format!("touch up {px} {py} {w} {h} {cid}"));
            }
        });
    }
    picture.add_controller(click);

    let last_mouse = Rc::new(Cell::new((0.0f64, 0.0f64)));
    let motion = gtk::EventControllerMotion::new();
    {
        let map = map_coords.clone();
        let drag = dragging.clone();
        let lm = last_mouse.clone();
        motion.connect_motion(move |_, x, y| {
            lm.set((x, y));
            if drag.get() {
                if let Some((px, py, w, h)) = map(x, y) {
                    let _ = send_daemon_cmd(&format!("touch move {px} {py} {w} {h} {cid}"));
                }
            }
        });
    }
    picture.add_controller(motion);

    // Mouse scroll wheel -> smooth touch-swipe on phone (or Ctrl+Scroll -> 2-finger pinch-to-zoom)
    {
        let scroll_ctrl = gtk::EventControllerScroll::new(
            gtk::EventControllerScrollFlags::BOTH_AXES,
        );
        let map = map_coords.clone();
        let lm = last_mouse.clone();
        let scroll_busy = Arc::new(AtomicBool::new(false));
        scroll_ctrl.connect_scroll(move |ctrl, dx, dy| {
            if dx.abs() < 0.01 && dy.abs() < 0.01 {
                return glib::Propagation::Proceed;
            }
            let (mx, my) = lm.get();
            let Some((px, py, w, h)) = map(mx, my) else {
                return glib::Propagation::Proceed;
            };
            if scroll_busy.swap(true, Ordering::AcqRel) {
                return glib::Propagation::Stop;
            }
            let busy = scroll_busy.clone();
            let is_ctrl = ctrl
                .current_event_state()
                .contains(gdk::ModifierType::CONTROL_MASK);
            std::thread::spawn(move || {
                if is_ctrl {
                    // 2-finger pinch-to-zoom centered at (px, py)
                    let zoom_in = dy < 0.0;
                    let r0: i32 = if zoom_in { 90 } else { 220 };
                    let r1: i32 = if zoom_in { 220 } else { 90 };
                    let clamp_x = |v: i32| v.clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let x0a = clamp_x(px as i32 - r0);
                    let x0b = clamp_x(px as i32 + r0);
                    let _ = send_daemon_cmd(&format!("mtouch 0 {w} {h} {cid} 0,{x0a},{py}"));
                    let _ = send_daemon_cmd(&format!("mtouch 261 {w} {h} {cid} 0,{x0a},{py} 1,{x0b},{py}"));
                    for step in 1..=4 {
                        std::thread::sleep(Duration::from_millis(12));
                        let r = r0 + (r1 - r0) * step / 4;
                        let xa = clamp_x(px as i32 - r);
                        let xb = clamp_x(px as i32 + r);
                        let _ = send_daemon_cmd(&format!("mtouch 2 {w} {h} {cid} 0,{xa},{py} 1,{xb},{py}"));
                    }
                    let x1a = clamp_x(px as i32 - r1);
                    let x1b = clamp_x(px as i32 + r1);
                    let _ = send_daemon_cmd(&format!("mtouch 262 {w} {h} {cid} 0,{x1a},{py} 1,{x1b},{py}"));
                    let _ = send_daemon_cmd(&format!("mtouch 1 {w} {h} {cid} 0,{x1a},{py}"));
                } else {
                    // Smooth vertical/horizontal swipe gesture
                    let swipe_dx = (-dx * 160.0).clamp(-360.0, 360.0) as i32;
                    let swipe_dy = (-dy * 220.0).clamp(-480.0, 480.0) as i32;
                    let clamp_x = |v: i32| v.clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let clamp_y = |v: i32| v.clamp(10, (h as i32).saturating_sub(10)) as u32;
                    let _ = send_daemon_cmd(&format!("touch down {px} {py} {w} {h} {cid}"));
                    for step in 1..=4 {
                        std::thread::sleep(Duration::from_millis(10));
                        let nx = clamp_x(px as i32 + swipe_dx * step / 4);
                        let ny = clamp_y(py as i32 + swipe_dy * step / 4);
                        let _ = send_daemon_cmd(&format!("touch move {nx} {ny} {w} {h} {cid}"));
                    }
                    let ex = clamp_x(px as i32 + swipe_dx);
                    let ey = clamp_y(py as i32 + swipe_dy);
                    let _ = send_daemon_cmd(&format!("touch up {ex} {ey} {w} {h} {cid}"));
                }
                busy.store(false, Ordering::Release);
            });
            glib::Propagation::Stop
        });
        picture.add_controller(scroll_ctrl);
    }

    // Touchpad pinch-to-zoom -> live 2-finger multitouch gesture on phone
    {
        let zoom_ctrl = gtk::GestureZoom::new();
        let pinch_state: Rc<Cell<Option<(u32, u32, u16, u16, i32)>>> = Rc::new(Cell::new(None));
        {
            let map = map_coords.clone();
            let lm = last_mouse.clone();
            let ps = pinch_state.clone();
            zoom_ctrl.connect_begin(move |g, _| {
                let (cx, cy) = g.bounding_box_center().unwrap_or_else(|| lm.get());
                if let Some((px, py, w, h)) = map(cx, cy) {
                    let r = 120i32;
                    let xa = (px as i32 - r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let xb = (px as i32 + r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let _ = send_daemon_cmd(&format!("mtouch 0 {w} {h} {cid} 0,{xa},{py}"));
                    let _ = send_daemon_cmd(&format!("mtouch 261 {w} {h} {cid} 0,{xa},{py} 1,{xb},{py}"));
                    ps.set(Some((px, py, w, h, r)));
                }
            });
        }
        {
            let ps = pinch_state.clone();
            zoom_ctrl.connect_scale_changed(move |_, scale| {
                if let Some((px, py, w, h, _)) = ps.get() {
                    let r = (120.0 * scale).clamp(30.0, 480.0) as i32;
                    let xa = (px as i32 - r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let xb = (px as i32 + r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let _ = send_daemon_cmd(&format!("mtouch 2 {w} {h} {cid} 0,{xa},{py} 1,{xb},{py}"));
                    ps.set(Some((px, py, w, h, r)));
                }
            });
        }
        {
            let ps = pinch_state.clone();
            zoom_ctrl.connect_end(move |_, _| {
                if let Some((px, py, w, h, r)) = ps.take() {
                    let xa = (px as i32 - r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let xb = (px as i32 + r).clamp(10, (w as i32).saturating_sub(10)) as u32;
                    let _ = send_daemon_cmd(&format!("mtouch 262 {w} {h} {cid} 0,{xa},{py} 1,{xb},{py}"));
                    let _ = send_daemon_cmd(&format!("mtouch 1 {w} {h} {cid} 0,{xa},{py}"));
                }
            });
        }
        picture.add_controller(zoom_ctrl);
    }

    let last_texture: Rc<std::cell::RefCell<Option<gdk::MemoryTexture>>> =
        Rc::new(std::cell::RefCell::new(None));

    // Helper: match live-synced shortcuts from `/tmp/oplus-connect-shortcuts.json`
    let match_shortcut_str = |binding: &str, key: gdk::Key, state: gdk::ModifierType| -> bool {
        let mut need_alt = false;
        let mut need_ctrl = false;
        let mut need_shift = false;
        let mut key_tok = String::new();
        for tok in binding.replace('+', " + ").split_whitespace() {
            match tok.to_lowercase().as_str() {
                "alt" | "⌥" | "option" => need_alt = true,
                "ctrl" | "control" | "⌃" | "cmd" | "⌘" => need_ctrl = true,
                "shift" | "⇧" => need_shift = true,
                "+" => {
                    if !key_tok.is_empty() {
                        continue;
                    }
                }
                other => key_tok = other.to_string(),
            }
        }
        if key_tok.is_empty() {
            if binding.trim().ends_with('+') {
                key_tok = "+".to_string();
            } else {
                return false;
            }
        }
        let has_alt = state.contains(gdk::ModifierType::ALT_MASK);
        let has_ctrl = state.contains(gdk::ModifierType::CONTROL_MASK);
        let has_shift = state.contains(gdk::ModifierType::SHIFT_MASK);
        if need_alt != has_alt || need_ctrl != has_ctrl || (need_shift && !has_shift) {
            return false;
        }
        let kname = key.name().map(|s| s.to_string().to_lowercase()).unwrap_or_default();
        let kunicode = key.to_unicode().map(|c| c.to_lowercase().to_string()).unwrap_or_default();
        match key_tok.as_str() {
            "=" | "+" | "equal" | "plus" => matches!(key, gdk::Key::equal | gdk::Key::plus | gdk::Key::KP_Add),
            "-" | "minus" => matches!(key, gdk::Key::minus | gdk::Key::underscore | gdk::Key::KP_Subtract),
            other => kname == other || kunicode == other,
        }
    };

    let game_mode = Rc::new(Cell::new(false));
    let game_wasd = Rc::new(Cell::new(0u8)); // bitmask: 1=W, 2=S, 4=A, 8=D
    // Full keyboard forwarding + live-synced O+ Connect shortcut keys + Game Keymap
    let key_ctrl = gtk::EventControllerKey::new();
    key_ctrl.set_propagation_phase(gtk::PropagationPhase::Capture);
    let win_for_keys = win.clone();
    let tex_for_keys = last_texture.clone();
    let gm_press = game_mode.clone();
    let gw_press = game_wasd.clone();
    let fw_gm = frame_w.clone();
    let fh_gm = frame_h.clone();
    let map_gdk_to_android = |key: gdk::Key, state: gdk::ModifierType| -> Option<(u32, u32)> {
        let mut meta = 0u32;
        if state.contains(gdk::ModifierType::SHIFT_MASK) {
            meta |= 0x01; // META_SHIFT_ON
        }
        if state.contains(gdk::ModifierType::ALT_MASK) {
            meta |= 0x02; // META_ALT_ON
        }
        if state.contains(gdk::ModifierType::CONTROL_MASK) {
            meta |= 0x1000; // META_CTRL_ON
        }
        // Special / navigation keys
        let special = match key {
            gdk::Key::Escape => Some(4u32),       // KEYCODE_BACK
            gdk::Key::Home => Some(3u32),         // KEYCODE_HOME
            gdk::Key::Return | gdk::Key::KP_Enter => Some(66u32), // KEYCODE_ENTER
            gdk::Key::BackSpace => Some(67u32),   // KEYCODE_DEL
            gdk::Key::Delete => Some(112u32),     // KEYCODE_FORWARD_DEL
            gdk::Key::Tab => Some(61u32),         // KEYCODE_TAB
            gdk::Key::space => Some(62u32),       // KEYCODE_SPACE
            gdk::Key::Up => Some(19u32),          // KEYCODE_DPAD_UP
            gdk::Key::Down => Some(20u32),        // KEYCODE_DPAD_DOWN
            gdk::Key::Left => Some(21u32),        // KEYCODE_DPAD_LEFT
            gdk::Key::Right => Some(22u32),       // KEYCODE_DPAD_RIGHT
            gdk::Key::Page_Up => Some(92u32),     // KEYCODE_PAGE_UP
            gdk::Key::Page_Down => Some(93u32),   // KEYCODE_PAGE_DOWN
            gdk::Key::End => Some(123u32),        // KEYCODE_MOVE_END
            _ => None,
        };
        if let Some(kc) = special {
            return Some((kc, meta));
        }
        // Printable ASCII characters -> Android KeyEvent keycodes
        let ch = key.to_unicode()?;
        let (kc, need_shift) = match ch {
            'a'..='z' => (29 + (ch as u32 - 'a' as u32), false),
            'A'..='Z' => (29 + (ch as u32 - 'A' as u32), true),
            '0'..='9' => (7 + (ch as u32 - '0' as u32), false),
            '!' => (8, true),
            '@' => (9, true),
            '#' => (10, true),
            '$' => (11, true),
            '%' => (12, true),
            '^' => (13, true),
            '&' => (14, true),
            '*' => (15, true),
            '(' => (16, true),
            ')' => (7, true),
            '-' => (69, false),
            '_' => (69, true),
            '=' => (70, false),
            '+' => (70, true),
            '[' => (71, false),
            '{' => (71, true),
            ']' => (72, false),
            '}' => (72, true),
            '\\' => (73, false),
            '|' => (73, true),
            ';' => (74, false),
            ':' => (74, true),
            '\'' => (75, false),
            '"' => (75, true),
            ',' => (55, false),
            '<' => (55, true),
            '.' => (56, false),
            '>' => (56, true),
            '/' => (76, false),
            '?' => (76, true),
            '`' => (68, false),
            '~' => (68, true),
            _ => return None,
        };
        if need_shift {
            meta |= 0x01;
        }
        Some((kc, meta))
    };
    key_ctrl.connect_key_pressed(move |_, key, _, state| {
        // Check live-synced O+ Connect shortcuts first (`/tmp/oplus-connect-shortcuts.json`)
        let sc: serde_json::Value = std::fs::read_to_string("/tmp/oplus-connect-shortcuts.json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let sc_home = sc.get("screen_home").and_then(|v| v.as_str()).unwrap_or("Alt H");
        let sc_zoom_in = sc.get("zoom_in").and_then(|v| v.as_str()).unwrap_or("Alt =");
        let sc_zoom_out = sc.get("zoom_out").and_then(|v| v.as_str()).unwrap_or("Alt -");
        let sc_shot = sc.get("screen_shot").and_then(|v| v.as_str()).unwrap_or("Alt A");
        let sc_toggle = sc.get("screen_control").and_then(|v| v.as_str()).unwrap_or("Alt W");

        if match_shortcut_str(sc_home, key, state) {
            let _ = send_daemon_cmd(&format!("key 3 0 tap {cid}"));
            return glib::Propagation::Stop;
        }
        if match_shortcut_str(sc_zoom_in, key, state) {
            let w = (win_for_keys.width().max(320) as f64 * 1.15).min(900.0) as i32;
            let h = (win_for_keys.height().max(640) as f64 * 1.15).min(1600.0) as i32;
            win_for_keys.set_default_size(w, h);
            return glib::Propagation::Stop;
        }
        if match_shortcut_str(sc_zoom_out, key, state) {
            let w = (win_for_keys.width().max(320) as f64 * 0.87).max(240.0) as i32;
            let h = (win_for_keys.height().max(640) as f64 * 0.87).max(520.0) as i32;
            win_for_keys.set_default_size(w, h);
            return glib::Propagation::Stop;
        }
        if match_shortcut_str(sc_shot, key, state) {
            if let Some(ref tex) = *tex_for_keys.borrow() {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                let dir = format!("{home}/Pictures/O+Connect");
                let _ = std::fs::create_dir_all(&dir);
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let path = format!("{dir}/Screenshot_{ts}.png");
                if tex.save_to_png(&path).is_ok() {
                    let _ = std::process::Command::new("notify-send")
                        .args(["O+ Connect", &format!("Saved screenshot: {path}")])
                        .spawn();
                }
            }
            return glib::Propagation::Stop;
        }
        if match_shortcut_str(sc_toggle, key, state) {
            win_for_keys.minimize();
            return glib::Propagation::Stop;
        }

        if gm_press.get() {
            let w = fw_gm.get().max(1220) as u32;
            let h = fh_gm.get().max(2712) as u32;
            let bit = match key {
                gdk::Key::w | gdk::Key::W => Some(1u8),
                gdk::Key::s | gdk::Key::S => Some(2u8),
                gdk::Key::a | gdk::Key::A => Some(4u8),
                gdk::Key::d | gdk::Key::D => Some(8u8),
                _ => None,
            };
            if let Some(b) = bit {
                let prev = gw_press.get();
                let next = prev | b;
                gw_press.set(next);
                let cx = (w as f64 * 0.20) as i32;
                let cy = (h as f64 * 0.72) as i32;
                let rad = (w.min(h) as f64 * 0.10) as i32;
                let dx = (if next & 8 != 0 { rad } else { 0 }) - (if next & 4 != 0 { rad } else { 0 });
                let dy = (if next & 2 != 0 { rad } else { 0 }) - (if next & 1 != 0 { rad } else { 0 });
                let tx = (cx + dx).clamp(10, w as i32 - 10) as u32;
                let ty = (cy + dy).clamp(10, h as i32 - 10) as u32;
                if prev == 0 {
                    let _ = send_daemon_cmd(&format!("touch down {cx} {cy} {w} {h} {cid}"));
                }
                let _ = send_daemon_cmd(&format!("touch move {tx} {ty} {w} {h} {cid}"));
                return glib::Propagation::Stop;
            }
            let action_pt = match key {
                gdk::Key::space => Some((0.84, 0.78)),
                gdk::Key::j | gdk::Key::J => Some((0.76, 0.70)),
                gdk::Key::k | gdk::Key::K => Some((0.86, 0.62)),
                gdk::Key::l | gdk::Key::L => Some((0.90, 0.50)),
                _ => None,
            };
            if let Some((rx, ry)) = action_pt {
                let tx = (w as f64 * rx) as u32;
                let ty = (h as f64 * ry) as u32;
                let _ = send_daemon_cmd(&format!("touch down {tx} {ty} {w} {h} {cid}"));
                return glib::Propagation::Stop;
            }
        }

        if let Some((kc, meta)) = map_gdk_to_android(key, state) {
            let _ = send_daemon_cmd(&format!("key {kc} {meta} down {cid}"));
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    let gm_rel = game_mode.clone();
    let gw_rel = game_wasd.clone();
    let fw_gmr = frame_w.clone();
    let fh_gmr = frame_h.clone();
    key_ctrl.connect_key_released(move |_, key, _, state| {
        if gm_rel.get() {
            let w = fw_gmr.get().max(1220) as u32;
            let h = fh_gmr.get().max(2712) as u32;
            let bit = match key {
                gdk::Key::w | gdk::Key::W => Some(1u8),
                gdk::Key::s | gdk::Key::S => Some(2u8),
                gdk::Key::a | gdk::Key::A => Some(4u8),
                gdk::Key::d | gdk::Key::D => Some(8u8),
                _ => None,
            };
            if let Some(b) = bit {
                let next = gw_rel.get() & !b;
                gw_rel.set(next);
                let cx = (w as f64 * 0.20) as i32;
                let cy = (h as f64 * 0.72) as i32;
                if next == 0 {
                    let _ = send_daemon_cmd(&format!("touch up {cx} {cy} {w} {h} {cid}"));
                } else {
                    let rad = (w.min(h) as f64 * 0.10) as i32;
                    let dx = (if next & 8 != 0 { rad } else { 0 }) - (if next & 4 != 0 { rad } else { 0 });
                    let dy = (if next & 2 != 0 { rad } else { 0 }) - (if next & 1 != 0 { rad } else { 0 });
                    let tx = (cx + dx).clamp(10, w as i32 - 10) as u32;
                    let ty = (cy + dy).clamp(10, h as i32 - 10) as u32;
                    let _ = send_daemon_cmd(&format!("touch move {tx} {ty} {w} {h} {cid}"));
                }
                return;
            }
            let action_pt = match key {
                gdk::Key::space => Some((0.84, 0.78)),
                gdk::Key::j | gdk::Key::J => Some((0.76, 0.70)),
                gdk::Key::k | gdk::Key::K => Some((0.86, 0.62)),
                gdk::Key::l | gdk::Key::L => Some((0.90, 0.50)),
                _ => None,
            };
            if let Some((rx, ry)) = action_pt {
                let tx = (w as f64 * rx) as u32;
                let ty = (h as f64 * ry) as u32;
                let _ = send_daemon_cmd(&format!("touch up {tx} {ty} {w} {h} {cid}"));
                return;
            }
        }
        if let Some((kc, meta)) = map_gdk_to_android(key, state) {
            let _ = send_daemon_cmd(&format!("key {kc} {meta} up {cid}"));
        }
    });
    win.add_controller(key_ctrl);

    // Privacy cover overlay driven by ColorOS `security_cover_state`
    let privacy_flag_path = format!("/tmp/oplus-connect-privacy-{cid}.flag");
    let _ = std::fs::write(&privacy_flag_path, "0");
    let rotation_flag_path = format!("/tmp/oplus-connect-rotation-{cid}.flag");
    let _ = std::fs::write(&rotation_flag_path, "0");
    let current_rotation = Rc::new(Cell::new(0i32));

    // Screenshot button (official macOS `screenshort_dark.svg`, Alt+A PNG capture)
    {
        let shot_btn = gtk::Button::builder()
            .child(&svg_image(SVG_MAC_SHOT, 15))
            .tooltip_text("Screenshot (Alt+A)")
            .css_classes(["macos-cast-tool-btn"])
            .build();
        let tex_ref = last_texture.clone();
        shot_btn.connect_clicked(move |_| {
            if let Some(ref tex) = *tex_ref.borrow() {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                let dir = format!("{home}/Pictures/O+Connect");
                let _ = std::fs::create_dir_all(&dir);
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let path = format!("{dir}/Screenshot_{ts}.png");
                if tex.save_to_png(&path).is_ok() {
                    let _ = std::process::Command::new("notify-send")
                        .args(["O+ Connect", &format!("Saved screenshot: {path}")])
                        .spawn();
                }
            }
        });
        right_tools.append(&shot_btn);
    }

    // Pin toggle (official `pin_dark.svg` / `unpin_dark.svg` — keeps bottom nav bar pinned when active)
    let nav_pinned = Rc::new(Cell::new(false));
    let pin_img = svg_image(SVG_MAC_PIN, 15);
    let pin_btn = gtk::ToggleButton::builder()
        .child(&pin_img)
        .tooltip_text("Pin floating nav bar")
        .css_classes(["macos-cast-tool-btn"])
        .build();
    right_tools.append(&pin_btn);
    right_tools.append(&more_btn);

    // Popover action: Rotate Portrait / Landscape
    {
        let rot_btn = gtk::Button::builder()
            .label("Rotate Portrait / Landscape")
            .css_classes(["macos-popover-btn"])
            .build();
        let cur_r = current_rotation.clone();
        let r_path = rotation_flag_path.clone();
        let pop = tools_popover.clone();
        rot_btn.connect_clicked(move |_| {
            let next = if cur_r.get() == 0 { 1 } else { 0 };
            cur_r.set(next);
            let _ = std::fs::write(&r_path, next.to_string());
            pop.popdown();
        });
        popover_box.append(&rot_btn);
    }

    // Popover action: Game Cast keymap toggle (WASD virtual joystick + Space/J/K/L taps)
    {
        let gm_btn = gtk::ToggleButton::builder()
            .label("Game Keymap (WASD + J/K/L)")
            .css_classes(["macos-popover-btn"])
            .build();
        let gm = game_mode.clone();
        let gw = game_wasd.clone();
        gm_btn.connect_toggled(move |btn| {
            let on = btn.is_active();
            gm.set(on);
            if !on {
                gw.set(0);
            }
            let _ = std::process::Command::new("notify-send")
                .args([
                    "O+ Connect",
                    if on {
                        "Game Keymap ON (WASD + Space/J/K/L)"
                    } else {
                        "Game Keymap OFF"
                    },
                ])
                .spawn();
        });
        popover_box.append(&gm_btn);
    }

    let video_overlay = gtk::Overlay::new();
    video_overlay.set_vexpand(true);
    video_overlay.set_hexpand(true);
    video_overlay.set_child(Some(&picture));

    // Official auto-hiding floating bottom navigation pill (`rgba(0,0,0,160)`, `border-radius: 36px`)
    let nav_revealer = gtk::Revealer::builder()
        .transition_type(gtk::RevealerTransitionType::Crossfade)
        .transition_duration(180)
        .reveal_child(false)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::End)
        .margin_bottom(16)
        .build();
    let nav_pill = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    nav_pill.add_css_class("macos-nav-pill");
    for (tip, svg_bytes, kc) in [
        ("Back (Esc)", SVG_MAC_BACK, 4u32),
        ("Home", SVG_MAC_HOME, 3u32),
        ("Recents", SVG_MAC_LIST, 187u32),
    ] {
        let btn = gtk::Button::builder()
            .child(&svg_image(svg_bytes, 14))
            .tooltip_text(tip)
            .css_classes(["macos-nav-pill-btn"])
            .build();
        btn.connect_clicked(move |_| {
            let _ = send_daemon_cmd(&format!("key {kc} 0 tap {cid}"));
        });
        nav_pill.append(&btn);
    }
    nav_revealer.set_child(Some(&nav_pill));
    video_overlay.add_overlay(&nav_revealer);

    {
        let np = nav_pinned.clone();
        let nr = nav_revealer.clone();
        let pi = pin_img.clone();
        pin_btn.connect_toggled(move |btn| {
            let on = btn.is_active();
            np.set(on);
            nr.set_reveal_child(on);
            if let Some(t) = svg_texture(if on { SVG_MAC_UNPIN } else { SVG_MAC_PIN }) {
                pi.set_paintable(Some(&t));
            }
        });
    }

    {
        let nav_motion = gtk::EventControllerMotion::new();
        let ov_ref = video_overlay.clone();
        let nr_move = nav_revealer.clone();
        let np_move = nav_pinned.clone();
        nav_motion.connect_motion(move |_, _, y| {
            if np_move.get() {
                nr_move.set_reveal_child(true);
                return;
            }
            let h = ov_ref.height() as f64;
            if h > 100.0 {
                if y >= h - 88.0 {
                    nr_move.set_reveal_child(true);
                } else if y < h - 116.0 {
                    nr_move.set_reveal_child(false);
                }
            }
        });
        let nr_leave = nav_revealer.clone();
        let np_leave = nav_pinned.clone();
        nav_motion.connect_leave(move |_| {
            if !np_leave.get() {
                nr_leave.set_reveal_child(false);
            }
        });
        video_overlay.add_controller(nav_motion);
    }

    // Official macOS `MainScreen::showLoadMask()` connecting overlay (`#1a1a1a` + spinning `Loading.png`)
    let loading_mask = gtk::Box::new(gtk::Orientation::Vertical, 12);
    loading_mask.add_css_class("macos-loading-mask");
    loading_mask.set_halign(gtk::Align::Fill);
    loading_mask.set_valign(gtk::Align::Fill);
    loading_mask.set_vexpand(true);
    loading_mask.set_hexpand(true);

    let loading_inner = gtk::Box::new(gtk::Orientation::Vertical, 14);
    loading_inner.set_halign(gtk::Align::Center);
    loading_inner.set_valign(gtk::Align::Center);
    loading_inner.set_vexpand(true);
    loading_inner.set_hexpand(true);

    let loading_spinner = svg_image(PNG_MAC_LOADING, 36);
    loading_spinner.add_css_class("macos-loading-spinner");
    let loading_label = gtk::Label::new(Some(&format!("Connecting to {title}…")));
    loading_label.add_css_class("macos-loading-label");
    loading_inner.append(&loading_spinner);
    loading_inner.append(&loading_label);
    loading_mask.append(&loading_inner);
    loading_mask.set_visible(true);
    video_overlay.add_overlay(&loading_mask);

    // Official `LockWgt` privacy cover overlay (`lockSvg.svg`)
    let privacy_cover = gtk::Box::new(gtk::Orientation::Vertical, 12);
    privacy_cover.set_halign(gtk::Align::Fill);
    privacy_cover.set_valign(gtk::Align::Fill);
    privacy_cover.set_vexpand(true);
    privacy_cover.set_hexpand(true);
    privacy_cover.add_css_class("privacy-cover");

    let privacy_inner = gtk::Box::new(gtk::Orientation::Vertical, 10);
    privacy_inner.set_halign(gtk::Align::Center);
    privacy_inner.set_valign(gtk::Align::Center);
    privacy_inner.set_vexpand(true);
    privacy_inner.set_hexpand(true);

    let lock_icon = svg_image(SVG_MAC_LOCK, 76);
    let privacy_title = gtk::Label::new(Some("App content hidden for your privacy"));
    privacy_title.add_css_class("title-3");
    let privacy_sub = gtk::Label::new(Some("Continue viewing on your phone"));
    privacy_sub.add_css_class("dim-label");

    privacy_inner.append(&lock_icon);
    privacy_inner.append(&privacy_title);
    privacy_inner.append(&privacy_sub);
    privacy_cover.append(&privacy_inner);
    privacy_cover.set_visible(false);
    video_overlay.add_overlay(&privacy_cover);

    // Official `DragFileMask` full-frame translucent drop overlay (`drag.svg` + `#0066FF`)
    let drag_mask = gtk::Box::new(gtk::Orientation::Vertical, 12);
    drag_mask.add_css_class("macos-drag-mask");
    drag_mask.set_halign(gtk::Align::Fill);
    drag_mask.set_valign(gtk::Align::Fill);
    drag_mask.set_vexpand(true);
    drag_mask.set_hexpand(true);

    let drag_inner = gtk::Box::new(gtk::Orientation::Vertical, 12);
    drag_inner.set_halign(gtk::Align::Center);
    drag_inner.set_valign(gtk::Align::Center);
    drag_inner.set_vexpand(true);
    drag_inner.set_hexpand(true);
    let drag_icon = svg_image(SVG_MAC_DRAG, 52);
    let drag_label_default = format!("Drop files to send to {title}");
    let drag_label = gtk::Label::new(Some(&drag_label_default));
    drag_label.add_css_class("macos-drag-mask-title");
    drag_inner.append(&drag_icon);
    drag_inner.append(&drag_label);
    drag_mask.append(&drag_inner);
    drag_mask.set_visible(false);
    video_overlay.add_overlay(&drag_mask);

    let cast_drop_target =
        gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let mask = drag_mask.clone();
        let lbl = drag_label.clone();
        let def_txt = drag_label_default.clone();
        cast_drop_target.connect_enter(move |_, _, _| {
            lbl.set_text(&def_txt);
            mask.set_visible(true);
            gdk::DragAction::COPY
        });
    }
    {
        let mask = drag_mask.clone();
        cast_drop_target.connect_leave(move |_| {
            mask.set_visible(false);
        });
    }
    {
        let mask = drag_mask.clone();
        let lbl = drag_label.clone();
        cast_drop_target.connect_drop(move |_, value, _, _| {
            if let Ok(fl) = value.get::<gdk::FileList>() {
                let mut quoted: Vec<String> = Vec::new();
                for f in fl.files() {
                    if let Some(p) = f.path() {
                        let s = p.to_string_lossy().replace('"', "\\\"");
                        quoted.push(format!("\"{s}\""));
                    }
                }
                if !quoted.is_empty() {
                    let count = quoted.len();
                    let cmd = format!("put {}", quoted.join(" "));
                    let _ = send_daemon_cmd(&cmd);
                    lbl.set_text(&format!("Sending {count} file(s) to phone..."));
                    mask.set_visible(true);
                    let mask_hide = mask.clone();
                    glib::timeout_add_local_once(Duration::from_millis(2000), move || {
                        mask_hide.set_visible(false);
                    });
                    return true;
                }
            }
            mask.set_visible(false);
            false
        });
    }
    video_overlay.add_controller(cast_drop_target);

    root.append(&video_overlay);
    win.set_content(Some(&root));

    let latest_frame: Arc<std::sync::Mutex<Option<VideoFrame>>> =
        Arc::new(std::sync::Mutex::new(None));
    let running = Arc::new(AtomicBool::new(true));
    let stream_ended = Arc::new(AtomicBool::new(false));

    {
        let run = running.clone();
        let cover = privacy_cover.clone();
        let flag_path = privacy_flag_path.clone();
        let rot_path = rotation_flag_path.clone();
        let cur_rot = current_rotation.clone();
        glib::timeout_add_local(Duration::from_millis(100), move || {
            if !run.load(Ordering::Relaxed) {
                return glib::ControlFlow::Break;
            }
            let show = std::fs::read_to_string(&flag_path)
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            if cover.is_visible() != show {
                cover.set_visible(show);
            }
            if let Ok(r_str) = std::fs::read_to_string(&rot_path) {
                if let Ok(r) = r_str.trim().parse::<i32>() {
                    if cur_rot.get() != r {
                        cur_rot.set(r);
                    }
                }
            }
            glib::ControlFlow::Continue
        });
    }

    let win_token = NEXT_CAST_WIN_TOKEN.fetch_add(1, Ordering::Relaxed);
    let wake_pending = Arc::new(AtomicBool::new(false));

    {
        let lf = latest_frame.clone();
        let wp = wake_pending.clone();
        let paintable_ref = gpu_paintable.clone();
        let fw = frame_w.clone();
        let fh = frame_h.clone();
        let run = running.clone();
        let lt = last_texture.clone();
        let se = stream_ended.clone();
        let cur_rot = current_rotation.clone();
        let win_fit = win.clone();
        let hdr_fit = titlebar_handle.clone();
        let loading_hide = loading_mask.clone();
        let my_title_fit = title.to_string();
        let last_fitted_key: Rc<Cell<(i32, i32, i32)>> = Rc::new(Cell::new((0, 0, -1)));
        FRAME_WAKE_HANDLERS.with(|m| {
            m.borrow_mut().insert(
                win_token,
                Box::new(move || {
                    wp.store(false, Ordering::Release);
                    if !run.load(Ordering::Relaxed) {
                        return false;
                    }
                    if se.load(Ordering::Relaxed) {
                        run.store(false, Ordering::Relaxed);
                        win_fit.close();
                        return false;
                    }
            if let Some(frame) = lf.lock().ok().and_then(|mut g| g.take()) {
                if loading_hide.is_visible() {
                    loading_hide.set_visible(false);
                }
                let rot = cur_rot.get();
                let is_landscape = rot == 1 || rot == 3 || frame.width > frame.height;
                let (eff_w, eff_h) = if is_landscape {
                    (frame.width.max(frame.height), frame.width.min(frame.height))
                } else {
                    (frame.width.min(frame.height), frame.width.max(frame.height))
                };
                fw.set(eff_w);
                fh.set(eff_h);
                if eff_w > 0
                    && eff_h > 0
                    && last_fitted_key.get() != (eff_w, eff_h, rot)
                {
                    last_fitted_key.set((eff_w, eff_h, rot));
                    let (mon_w, mon_h) = gdk::Display::default()
                        .and_then(|d| {
                            win_fit
                                .surface()
                                .and_then(|s| d.monitor_at_surface(&s))
                                .or_else(|| d.monitors().item(0).and_downcast::<gdk::Monitor>())
                        })
                        .map(|m| {
                            let g = m.geometry();
                            (g.width() as f64, g.height() as f64)
                        })
                        .unwrap_or((1920.0, 1080.0));
                    let hdr_h = (hdr_fit.height().max(42)) as f64;
                    let max_h = (mon_h * 0.88).max(600.0);
                    let max_w = (mon_w * 0.80).max(400.0);
                    let aspect = eff_w as f64 / eff_h as f64;
                    let (target_w, target_h) = if !is_landscape {
                        let vid_h = (max_h - hdr_h).max(400.0);
                        let vid_w = (vid_h * aspect).min(max_w);
                        let final_vid_h = vid_w / aspect;
                        (vid_w.round() as i32, (final_vid_h + hdr_h).round() as i32)
                    } else {
                        let mut vid_w = (mon_w * 0.72).min(max_w);
                        let mut vid_h = vid_w / aspect;
                        if vid_h + hdr_h > max_h {
                            vid_h = (max_h - hdr_h).max(300.0);
                            vid_w = vid_h * aspect;
                        }
                        (vid_w.round() as i32, (vid_h + hdr_h).round() as i32)
                    };
                    let w_clamped = target_w.max(300);
                    let h_clamped = target_h.max(300);
                    eprintln!(
                        "[oplus-connect-ui] auto-fit frame={}x{} rot={} -> window={}x{}",
                        frame.width, frame.height, rot, w_clamped, h_clamped
                    );
                    win_fit.set_default_size(w_clamped, h_clamped);
                    // On tiling Wayland compositors (Niri / Hyprland / Sway), `set_default_size`
                    // on an already-mapped floating window is ignored; resize via compositor IPC.
                    let my_pid = std::process::id() as u64;
                    let is_niri = std::env::var_os("NIRI_SOCKET").is_some();
                    let is_hypr = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some();
                    let is_sway = std::env::var_os("SWAYSOCK").is_some();
                    if is_niri || is_hypr || is_sway {
                        let title_match = my_title_fit.clone();
                        std::thread::spawn(move || {
                            let w_s = w_clamped.to_string();
                            let h_s = h_clamped.to_string();
                            if is_niri {
                                for attempt in 0..10 {
                                    if attempt > 0 {
                                        std::thread::sleep(Duration::from_millis(120));
                                    }
                                    if let Ok(out) = std::process::Command::new("niri")
                                        .args(["msg", "-j", "windows"])
                                        .output()
                                    {
                                        if let Ok(wins) =
                                            serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout)
                                        {
                                            if let Some(id) = wins.iter().find_map(|w| {
                                                let pid_ok = w.get("pid").and_then(|p| p.as_u64()) == Some(my_pid);
                                                let app_ok = w
                                                    .get("app_id")
                                                    .and_then(|a| a.as_str())
                                                    .map(|a| a.contains("oplus-connect-ui") || a.contains("ConnectLinux"))
                                                    .unwrap_or(false);
                                                let title_ok = w.get("title").and_then(|t| t.as_str()) == Some(title_match.as_str());
                                                if pid_ok || (app_ok && title_ok) {
                                                    w.get("id").and_then(|i| i.as_u64())
                                                } else {
                                                    None
                                                }
                                            }) {
                                                let id_s = id.to_string();
                                                let _ = std::process::Command::new("niri")
                                                    .args(["msg", "action", "set-window-width", "--id", &id_s, &w_s])
                                                    .status();
                                                let _ = std::process::Command::new("niri")
                                                    .args(["msg", "action", "set-window-height", "--id", &id_s, &h_s])
                                                    .status();
                                                break;
                                            }
                                        }
                                    }
                                }
                            } else if is_hypr {
                                let arg = format!("exact {w_clamped} {h_clamped},pid:{my_pid}");
                                let _ = std::process::Command::new("hyprctl")
                                    .args(["dispatch", "resizewindowpixel", &arg])
                                    .status();
                            } else if is_sway {
                                let arg = format!("[pid={my_pid}] resize set {w_clamped} {h_clamped}");
                                let _ = std::process::Command::new("swaymsg")
                                    .arg(&arg)
                                    .status();
                            }
                        });
                    }
                }
                let tex = gdk::MemoryTexture::new(
                    frame.width,
                    frame.height,
                    gdk::MemoryFormat::R8g8b8a8,
                    &frame.bytes,
                    frame.stride,
                );
                let tex_up: gdk::Texture = tex.clone().upcast();
                let apply_rot = if frame.width > frame.height { 0 } else { rot };
                paintable_ref.set_frame(tex_up, apply_rot);
                *lt.borrow_mut() = Some(tex);
            }
            true
                }),
            );
        });
    }

    {
        let lf = latest_frame.clone();
        let wp = wake_pending.clone();
        let run = running.clone();
        let se = stream_ended.clone();
        let sock_path = if cid == 0 {
            VIDEO_SOCK.to_string()
        } else {
            format!("/tmp/oplus-connectd-video-{cid}.sock")
        };
        std::thread::spawn(move || {
            let mut stream = None;
            for _ in 0..80 {
                if !run.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(s) = UnixStream::connect(&sock_path) {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    stream = Some(s);
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let mut stream = match stream {
                Some(s) => s,
                None => return,
            };

            let decode_and_convert = if gst::ElementFactory::find("vah264dec").is_some() {
                "vah264dec compliance=flexible ! queue leaky=downstream max-size-buffers=1 max-size-bytes=0 max-size-time=0 ! videoconvert n-threads=2"
            } else {
                "avdec_h264 max-threads=2 ! queue leaky=downstream max-size-buffers=1 max-size-bytes=0 max-size-time=0 ! videoconvert n-threads=2"
            };
            let desc = format!(
                "appsrc name=src is-live=true format=time do-timestamp=true max-bytes=0 ! h264parse ! {decode_and_convert} ! video/x-raw,format=RGBA ! appsink name=sink sync=false max-buffers=1 drop=true"
            );
            let pipeline = match gst::parse::launch(&desc) {
                Ok(p) => p.downcast::<gst::Pipeline>().unwrap(),
                Err(_) => return,
            };
            let appsrc = pipeline
                .by_name("src")
                .unwrap()
                .downcast::<gst_app::AppSrc>()
                .unwrap();
            let appsink = pipeline
                .by_name("sink")
                .unwrap()
                .downcast::<gst_app::AppSink>()
                .unwrap();

            let wp_cb = wp.clone();
            appsink.set_callbacks(
                gst_app::AppSinkCallbacks::builder()
                    .new_sample(move |sink| {
                        let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                        let caps = sample.caps().ok_or(gst::FlowError::Error)?;
                        let info = gst_video::VideoInfo::from_caps(caps)
                            .map_err(|_| gst::FlowError::Error)?;
                        let buffer = sample.buffer_owned().ok_or(gst::FlowError::Error)?;
                        let mapped = buffer
                            .into_mapped_buffer_readable()
                            .map_err(|_| gst::FlowError::Error)?;
                        let vf = VideoFrame {
                            width: info.width() as i32,
                            height: info.height() as i32,
                            stride: info.stride()[0] as usize,
                            bytes: glib::Bytes::from_owned(mapped),
                        };
                        if let Ok(mut g) = lf.lock() {
                            *g = Some(vf);
                        }
                        if !wp_cb.swap(true, Ordering::AcqRel) {
                            glib::MainContext::default().invoke(move || {
                                dispatch_cast_frame_wake(win_token);
                            });
                        }
                        Ok(gst::FlowSuccess::Ok)
                    })
                    .build(),
            );

            let _ = pipeline.set_state(gst::State::Playing);
            let mut buf = vec![0u8; 65536];
            while run.load(Ordering::Relaxed) {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let gbuf = gst::Buffer::from_slice(buf[..n].to_vec());
                        if appsrc.push_buffer(gbuf).is_err() {
                            break;
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            let _ = appsrc.end_of_stream();
            let _ = pipeline.set_state(gst::State::Null);
            if run.load(Ordering::Relaxed) {
                se.store(true, Ordering::Relaxed);
                if !wp.swap(true, Ordering::AcqRel) {
                    glib::MainContext::default().invoke(move || {
                        dispatch_cast_frame_wake(win_token);
                    });
                }
            }
        });
    }

    {
        let run = running.clone();
        win.connect_close_request(move |_| {
            run.store(false, Ordering::Relaxed);
            FRAME_WAKE_HANDLERS.with(|m| {
                m.borrow_mut().remove(&win_token);
            });
            let _ = send_daemon_cmd(&format!("cast stop {cid}"));
            glib::Propagation::Proceed
        });
    }

    win.present();
}

fn load_css() {
    let provider = gtk::CssProvider::new();
    provider.load_from_data(APP_CSS);
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn build_ui(app: &adw::Application) {
    load_css();
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);

    let (dev_name, dev_ip) = read_paired_device_label();
    let daemon_online = Path::new(CTRL_SOCK).exists();
    let saved_account = Rc::new(RefCell::new(account::load_saved_account()));

    let win = adw::ApplicationWindow::builder()
        .application(app)
        .title("O+ Connect")
        .default_width(980)
        .default_height(660)
        .css_classes(["oplus-window"])
        .build();

    let outer = gtk::Box::new(gtk::Orientation::Horizontal, 0);

    // ================= LEFT FROSTED SIDEBAR (macOS O+ Connect layout) =================
    let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 12);
    sidebar.set_width_request(236);
    sidebar.add_css_class("oplus-sidebar");

    // Brand header
    let brand_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    brand_row.set_margin_top(4);
    brand_row.set_margin_bottom(4);
    let brand_lbl = gtk::Label::new(Some("O+ Connect"));
    brand_lbl.add_css_class("oplus-brand-title");
    brand_lbl.set_halign(gtk::Align::Start);
    brand_row.append(&brand_lbl);
    sidebar.append(&brand_row);

    // OPPO Account Card (top of sidebar, 1:1 macOS O+ Connect)
    let acc_btn = gtk::Button::builder()
        .css_classes(["oplus-account-card"])
        .build();
    let acc_box = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let avatar_lbl = gtk::Label::new(Some("O"));
    avatar_lbl.add_css_class("oplus-avatar");
    avatar_lbl.set_valign(gtk::Align::Center);
    let acc_text_box = gtk::Box::new(gtk::Orientation::Vertical, 2);
    let acc_name_lbl = gtk::Label::new(None);
    acc_name_lbl.set_halign(gtk::Align::Start);
    acc_name_lbl.set_ellipsize(gtk::pango::EllipsizeMode::End);
    let acc_sub_lbl = gtk::Label::new(None);
    acc_sub_lbl.add_css_class("oplus-dim");
    acc_sub_lbl.set_halign(gtk::Align::Start);
    acc_text_box.append(&acc_name_lbl);
    acc_text_box.append(&acc_sub_lbl);
    acc_box.append(&avatar_lbl);
    acc_box.append(&acc_text_box);
    acc_btn.set_child(Some(&acc_box));
    sidebar.append(&acc_btn);

    let refresh_account_ui = {
        let av = avatar_lbl.clone();
        let name = acc_name_lbl.clone();
        let sub = acc_sub_lbl.clone();
        let sa = saved_account.clone();
        Rc::new(move || {
            if let Some(ref a) = *sa.borrow() {
                let first_ch = a
                    .user_name
                    .chars()
                    .next()
                    .unwrap_or('O')
                    .to_uppercase()
                    .to_string();
                av.set_text(&first_ch);
                name.set_text(&a.user_name);
                sub.set_text(&format!("OPPO ID • {}", a.account_digest));
            } else {
                av.set_text("O+");
                name.set_text("Sign in");
                sub.set_text("OPPO / OnePlus Account");
            }
        })
    };
    refresh_account_ui();

    {
        let win_c = win.clone();
        let sa = saved_account.clone();
        let refresh = refresh_account_ui.clone();
        acc_btn.connect_clicked(move |_| {
            let sa2 = sa.clone();
            let r2 = refresh.clone();
            open_account_login_dialog(
                &win_c,
                Rc::new(move |new_acc| {
                    *sa2.borrow_mut() = Some(new_acc);
                    r2();
                }),
            );
        });
    }

    // Navigation stack
    let stack = gtk::Stack::new();
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    stack.set_transition_duration(140);
    stack.set_hexpand(true);
    stack.set_vexpand(true);

    let nav_items = [
        ("home", "Overview", "go-home-symbolic"),
        ("files", "Phone Files", "folder-symbolic"),
        ("apps", "App Cast", "view-app-grid-symbolic"),
        ("notifs", "Notifications", "preferences-system-notifications-symbolic"),
        ("settings", "Settings", "emblem-system-symbolic"),
    ];

    let nav_buttons: Rc<RefCell<Vec<(String, gtk::Button)>>> = Rc::new(RefCell::new(Vec::new()));
    let nav_box = gtk::Box::new(gtk::Orientation::Vertical, 4);
    nav_box.set_margin_top(6);

    for (id, label, icon) in nav_items {
        let btn = gtk::Button::builder()
            .css_classes(["oplus-nav-btn"])
            .build();
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        row.append(&gtk::Image::from_icon_name(icon));
        let l = gtk::Label::new(Some(label));
        l.set_halign(gtk::Align::Start);
        row.append(&l);
        btn.set_child(Some(&row));
        if id == "home" {
            btn.add_css_class("active");
        }
        nav_buttons.borrow_mut().push((id.to_string(), btn.clone()));
        let stack_c = stack.clone();
        let btns_c = nav_buttons.clone();
        let target_id = id.to_string();
        btn.connect_clicked(move |_| {
            stack_c.set_visible_child_name(&target_id);
            for (bid, b) in btns_c.borrow().iter() {
                if bid == &target_id {
                    b.add_css_class("active");
                } else {
                    b.remove_css_class("active");
                }
            }
        });
        nav_box.append(&btn);
    }
    sidebar.append(&nav_box);

    // Spacer + Connected Device footer pill in sidebar
    let spacer = gtk::Box::new(gtk::Orientation::Vertical, 0);
    spacer.set_vexpand(true);
    sidebar.append(&spacer);

    let dev_footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    dev_footer.add_css_class("oplus-card");
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("oplus-status-dot");
    if !daemon_online {
        dot.add_css_class("offline");
    }
    dot.set_valign(gtk::Align::Center);
    let dev_lbl = gtk::Label::new(Some(&dev_name));
    dev_lbl.set_ellipsize(gtk::pango::EllipsizeMode::End);
    dev_lbl.set_hexpand(true);
    dev_lbl.set_halign(gtk::Align::Start);
    dev_footer.append(&dot);
    dev_footer.append(&dev_lbl);
    sidebar.append(&dev_footer);

    outer.append(&sidebar);

    // ================= RIGHT MAIN CONTENT AREA =================
    let right_col = gtk::Box::new(gtk::Orientation::Vertical, 0);
    right_col.set_hexpand(true);
    let top_bar = adw::HeaderBar::builder()
        .show_title(false)
        .css_classes(["flat"])
        .build();
    right_col.append(&top_bar);

    // --- PAGE 1: OVERVIEW (1:1 macOS O+ Connect Home) ---
    let home_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    let home_box = gtk::Box::new(gtk::Orientation::Vertical, 20);
    home_box.add_css_class("oplus-content");

    // Device Hero Card
    let hero = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    hero.add_css_class("oplus-hero-card");
    let phone_icon = gtk::Image::builder()
        .icon_name("phone-symbolic")
        .pixel_size(44)
        .build();
    let hero_info = gtk::Box::new(gtk::Orientation::Vertical, 4);
    hero_info.set_hexpand(true);
    let h_name = gtk::Label::new(Some(&dev_name));
    h_name.add_css_class("oplus-device-name");
    h_name.set_halign(gtk::Align::Start);
    let h_sub_text = if daemon_online {
        if dev_ip.is_empty() {
            "Connected over LAN • Zero-Tap Auto-Reconnect".to_string()
        } else {
            format!("Connected ({dev_ip}) • Zero-Tap Auto-Reconnect")
        }
    } else {
        "Waiting for oplus-connectd daemon…".to_string()
    };
    let h_sub = gtk::Label::new(Some(&h_sub_text));
    h_sub.add_css_class("oplus-dim");
    h_sub.set_halign(gtk::Align::Start);
    hero_info.append(&h_name);
    hero_info.append(&h_sub);

    let mirror_btn = gtk::Button::builder()
        .label("Phone Screen")
        .valign(gtk::Align::Center)
        .css_classes(["oplus-primary-btn"])
        .build();
    {
        let app_c = app.clone();
        let name_c = dev_name.clone();
        mirror_btn.connect_clicked(move |_| {
            open_cast_window(&app_c, &name_c, "", 0);
        });
    }
    hero.append(&phone_icon);
    hero.append(&hero_info);
    hero.append(&mirror_btn);
    home_box.append(&hero);

    // Recent Apps Strip (1-click Per-App Cast)
    let apps_hdr = gtk::Label::new(Some("Recent Phone Apps — Click to Open App Window"));
    apps_hdr.add_css_class("oplus-section-title");
    apps_hdr.set_halign(gtk::Align::Start);
    home_box.append(&apps_hdr);

    let quick_apps = [
        ("Settings", "preferences-system-symbolic", "com.android.settings"),
        ("X", "user-available-symbolic", "com.twitter.android"),
        ("Messenger", "mail-send-symbolic", "com.facebook.orca"),
        ("Messages", "chat-message-new-symbolic", "com.android.mms"),
        ("Files", "folder-symbolic", "com.coloros.filemanager"),
        ("Clock", "alarm-symbolic", "com.coloros.alarmclock"),
    ];

    let recent_grid = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .max_children_per_line(6)
        .min_children_per_line(3)
        .column_spacing(10)
        .row_spacing(10)
        .homogeneous(true)
        .build();
    for (label, icon, pkg) in quick_apps {
        let tile = gtk::Button::builder()
            .css_classes(["oplus-app-tile"])
            .build();
        let tb = gtk::Box::new(gtk::Orientation::Vertical, 6);
        tb.append(&gtk::Image::builder().icon_name(icon).pixel_size(24).build());
        tb.append(&gtk::Label::new(Some(label)));
        tile.set_child(Some(&tb));
        let app_c = app.clone();
        tile.connect_clicked(move |_| {
            open_cast_window(&app_c, label, pkg, 1);
        });
        recent_grid.append(&tile);
    }
    home_box.append(&recent_grid);

    // Active Continuity Features Row
    let feat_hdr = gtk::Label::new(Some("Cross-Device Continuity"));
    feat_hdr.add_css_class("oplus-section-title");
    feat_hdr.set_halign(gtk::Align::Start);
    home_box.append(&feat_hdr);

    let feat_row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    feat_row.set_homogeneous(true);
    for (title, desc) in [
        ("Shared Clipboard", "Bidirectional text sync active"),
        ("Notifications", "Live sync + replies via Wayland"),
        ("O+ Share", "High-speed LAN HTTPS transfer"),
    ] {
        let c = gtk::Box::new(gtk::Orientation::Vertical, 6);
        c.add_css_class("oplus-card");
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let t = gtk::Label::new(Some(title));
        t.set_halign(gtk::Align::Start);
        t.set_hexpand(true);
        let badge = gtk::Label::new(Some("Active"));
        badge.add_css_class("oplus-pill-badge");
        top.append(&t);
        top.append(&badge);
        let d = gtk::Label::new(Some(desc));
        d.add_css_class("oplus-dim");
        d.set_halign(gtk::Align::Start);
        c.append(&top);
        c.append(&d);
        feat_row.append(&c);
    }
    home_box.append(&feat_row);
    home_scroll.set_child(Some(&home_box));
    stack.add_named(&home_scroll, Some("home"));

    // --- PAGE 2: PHONE FILES (O+ Share) ---
    let files_box = gtk::Box::new(gtk::Orientation::Vertical, 16);
    files_box.add_css_class("oplus-content");
    let f_hdr = gtk::Label::new(Some("Phone Files & O+ Share"));
    f_hdr.add_css_class("oplus-device-name");
    f_hdr.set_halign(gtk::Align::Start);
    files_box.append(&f_hdr);

    let f_status = Rc::new(RefCell::new(gtk::Label::new(Some(
        "Default phone folder: /storage/emulated/0/Download/OPPO Connect/",
    ))));
    f_status.borrow().add_css_class("oplus-dim");
    f_status.borrow().set_halign(gtk::Align::Start);

    let send_card = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    send_card.add_css_class("oplus-card");
    let sc_lbl = gtk::Label::new(Some("Send local files to your phone's OPPO Connect folder"));
    sc_lbl.set_hexpand(true);
    sc_lbl.set_halign(gtk::Align::Start);
    let send_btn = gtk::Button::builder()
        .label("Send Files…")
        .css_classes(["oplus-primary-btn"])
        .build();
    {
        let win_c = win.clone();
        let st = f_status.clone();
        send_btn.connect_clicked(move |_| {
            let dialog = gtk::FileDialog::builder()
                .title("Send Files to Phone (OPPO Connect)")
                .build();
            let st2 = st.clone();
            dialog.open_multiple(Some(&win_c), gtk::gio::Cancellable::NONE, move |res| {
                if let Ok(list) = res {
                    let mut paths = Vec::new();
                    for i in 0..list.n_items() {
                        if let Some(obj) = list.item(i) {
                            if let Ok(f) = obj.downcast::<gtk::gio::File>() {
                                if let Some(p) = f.path() {
                                    paths.push(format!("\"{}\"", p.display()));
                                }
                            }
                        }
                    }
                    if !paths.is_empty() {
                        let cmd = format!("put {}", paths.join(" "));
                        match send_daemon_cmd(&cmd) {
                            Ok(()) => st2
                                .borrow()
                                .set_text(&format!("Sending {} file(s) to OPPO Connect…", paths.len())),
                            Err(e) => st2.borrow().set_text(&e),
                        }
                    }
                }
            });
        });
    }
    send_card.append(&sc_lbl);
    send_card.append(&send_btn);
    files_box.append(&send_card);

    let pull_card = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    pull_card.add_css_class("oplus-card");
    let pull_entry = gtk::Entry::builder()
        .placeholder_text("/storage/emulated/0/Download/file.jpg")
        .hexpand(true)
        .build();
    let pull_btn = gtk::Button::builder()
        .label("Download to PC")
        .css_classes(["oplus-primary-btn"])
        .build();
    {
        let e = pull_entry.clone();
        let st = f_status.clone();
        pull_btn.connect_clicked(move |_| {
            let p = e.text().trim().to_string();
            if !p.is_empty() {
                match send_daemon_cmd(&format!("get \"{p}\"")) {
                    Ok(()) => st
                        .borrow()
                        .set_text(&format!("Downloading {p} to ~/Downloads/O+Connect/…")),
                    Err(err) => st.borrow().set_text(&err),
                }
            }
        });
    }
    pull_card.append(&pull_entry);
    pull_card.append(&pull_btn);
    files_box.append(&pull_card);
    files_box.append(&*f_status.borrow());
    stack.add_named(&files_box, Some("files"));

    // --- PAGE 3: APP CAST ---
    let apps_box = gtk::Box::new(gtk::Orientation::Vertical, 16);
    apps_box.add_css_class("oplus-content");
    let a_hdr = gtk::Label::new(Some("App Cast — Virtual Display Windows"));
    a_hdr.add_css_class("oplus-device-name");
    a_hdr.set_halign(gtk::Align::Start);
    apps_box.append(&a_hdr);

    let pkg_card = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    pkg_card.add_css_class("oplus-card");
    let pkg_entry = gtk::Entry::builder()
        .placeholder_text("Enter any Android package (e.g. com.reddit.frontpage)")
        .hexpand(true)
        .build();
    let pkg_btn = gtk::Button::builder()
        .label("Launch App Window")
        .css_classes(["oplus-primary-btn"])
        .build();
    {
        let app_c = app.clone();
        let e = pkg_entry.clone();
        pkg_btn.connect_clicked(move |_| {
            let pkg = e.text().trim().to_string();
            if !pkg.is_empty() {
                open_cast_window(&app_c, &pkg, &pkg, 1);
            }
        });
    }
    pkg_card.append(&pkg_entry);
    pkg_card.append(&pkg_btn);
    apps_box.append(&pkg_card);
    stack.add_named(&apps_box, Some("apps"));

    // --- PAGE 4: NOTIFICATIONS ---
    let notifs_box = gtk::Box::new(gtk::Orientation::Vertical, 16);
    notifs_box.add_css_class("oplus-content");
    let n_hdr = gtk::Label::new(Some("Phone Notifications"));
    n_hdr.add_css_class("oplus-device-name");
    n_hdr.set_halign(gtk::Align::Start);
    let n_card = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    n_card.add_css_class("oplus-card");
    let n_lbl = gtk::Label::new(Some(
        "Live phone notifications appear natively in your Linux desktop notification center with app icons and quick actions.",
    ));
    n_lbl.set_wrap(true);
    n_lbl.set_hexpand(true);
    n_lbl.set_halign(gtk::Align::Start);
    let dismiss_btn = gtk::Button::builder()
        .label("Clear All")
        .css_classes(["oplus-primary-btn"])
        .build();
    dismiss_btn.connect_clicked(|_| {
        let _ = send_daemon_cmd("dismiss all");
    });
    n_card.append(&n_lbl);
    n_card.append(&dismiss_btn);
    notifs_box.append(&n_hdr);
    notifs_box.append(&n_card);
    stack.add_named(&notifs_box, Some("notifs"));

    // --- PAGE 5: SETTINGS & ACCOUNT ---
    let set_box = gtk::Box::new(gtk::Orientation::Vertical, 16);
    set_box.add_css_class("oplus-content");
    let s_hdr = gtk::Label::new(Some("Settings & OPPO Account"));
    s_hdr.add_css_class("oplus-device-name");
    s_hdr.set_halign(gtk::Align::Start);
    set_box.append(&s_hdr);

    let s_acc_card = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    s_acc_card.add_css_class("oplus-card");
    let s_acc_lbl = gtk::Label::new(Some(
        "Sign in with your OPPO / OnePlus Account to sync account identity and unlock cloud-linked O+ Connect features.",
    ));
    s_acc_lbl.set_wrap(true);
    s_acc_lbl.set_hexpand(true);
    s_acc_lbl.set_halign(gtk::Align::Start);
    let sign_in_btn = gtk::Button::builder()
        .label("Sign In")
        .css_classes(["oplus-primary-btn"])
        .build();
    let sign_out_btn = gtk::Button::builder()
        .label("Sign Out")
        .css_classes(["destructive-action", "pill"])
        .build();
    {
        let win_c = win.clone();
        let sa = saved_account.clone();
        let r = refresh_account_ui.clone();
        sign_in_btn.connect_clicked(move |_| {
            let sa2 = sa.clone();
            let r2 = r.clone();
            open_account_login_dialog(
                &win_c,
                Rc::new(move |new_acc| {
                    *sa2.borrow_mut() = Some(new_acc);
                    r2();
                }),
            );
        });
    }
    {
        let sa = saved_account.clone();
        let r = refresh_account_ui.clone();
        sign_out_btn.connect_clicked(move |_| {
            if let Some(acc) = sa.borrow_mut().take() {
                std::thread::spawn(move || account::logout_account(&acc));
                r();
            }
        });
    }
    s_acc_card.append(&s_acc_lbl);
    s_acc_card.append(&sign_in_btn);
    s_acc_card.append(&sign_out_btn);
    set_box.append(&s_acc_card);
    stack.add_named(&set_box, Some("settings"));

    right_col.append(&stack);
    outer.append(&right_col);

    win.set_content(Some(&outer));
    win.present();
}

/// Native GTK4 floating drop-zone pill ("Drag to floating window to send files").
/// Uses GTK4's native Wayland/X11 `DropTarget` for `gdk::FileList`, so dragging files/folders
/// from Dolphin, Nautilus, Thunar, etc. works reliably on all compositors.
fn open_drop_zone_window(app: &adw::Application) {
    let win = adw::Window::builder()
        .application(app)
        .title("O+ Connect Drop Zone")
        .default_width(240)
        .default_height(78)
        .resizable(false)
        .css_classes(["oplus-drop-window"])
        .build();

    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let header = adw::HeaderBar::builder()
        .css_classes(["oplus-cast-topbar", "flat"])
        .decoration_layout(":close")
        .build();
    let title_lbl = gtk::Label::new(Some("Send to Phone"));
    title_lbl.add_css_class("caption");
    header.set_title_widget(Some(&title_lbl));
    root.append(&header);

    let zone = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    zone.set_margin_start(14);
    zone.set_margin_end(14);
    zone.set_margin_top(6);
    zone.set_margin_bottom(10);
    zone.set_halign(gtk::Align::Center);
    zone.set_valign(gtk::Align::Center);
    zone.add_css_class("oplus-drop-pill");

    let icon = gtk::Image::from_icon_name("document-send-symbolic");
    icon.set_pixel_size(20);
    let status = gtk::Label::new(Some("Drop files here"));
    zone.append(&icon);
    zone.append(&status);
    root.append(&zone);

    let drop_target = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let st = status.clone();
        drop_target.connect_enter(move |_, _, _| {
            st.set_text("Release to send!");
            gdk::DragAction::COPY
        });
    }
    {
        let st = status.clone();
        drop_target.connect_leave(move |_| {
            st.set_text("Drop files here");
        });
    }
    {
        let st = status.clone();
        drop_target.connect_drop(move |_, val, _, _| {
            if let Ok(list) = val.get::<gdk::FileList>() {
                let mut quoted: Vec<String> = Vec::new();
                for f in list.files() {
                    if let Some(p) = f.path() {
                        let s = p.to_string_lossy().replace('"', "\\\"");
                        quoted.push(format!("\"{s}\""));
                    }
                }
                if !quoted.is_empty() {
                    let count = quoted.len();
                    let cmd = format!("put {}", quoted.join(" "));
                    let _ = send_daemon_cmd(&cmd);
                    st.set_text(&format!("Sending {count} item(s)..."));
                    let st_reset = st.clone();
                    glib::timeout_add_local_once(Duration::from_secs(3), move || {
                        st_reset.set_text("Drop files here");
                    });
                    return true;
                }
            }
            false
        });
    }
    root.add_controller(drop_target);

    win.set_content(Some(&root));
    win.present();
}

fn main() {
    gst::init().expect("Failed to initialize GStreamer");
    let drop_zone_only = std::env::var("OPLUS_DROP_ZONE").is_ok();
    let mirror_only = std::env::var("OPLUS_MIRROR_ONLY").is_ok();
    let mirror_pkg = std::env::var("OPLUS_MIRROR_PKG").unwrap_or_default();
    let mirror_title = std::env::var("OPLUS_MIRROR_TITLE").unwrap_or_default();
    let mirror_cid = std::env::var("OPLUS_MIRROR_CID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let app = adw::Application::builder()
        .application_id(if drop_zone_only {
            "org.oplus.ConnectLinux.DropZone"
        } else if mirror_only {
            "org.oplus.ConnectLinux.Mirror"
        } else {
            "org.oplus.ConnectLinux"
        })
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    if drop_zone_only {
        app.connect_activate(|app| {
            adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
            let display = gdk::Display::default().expect("Could not connect to a display");
            let provider = gtk::CssProvider::new();
            provider.load_from_data(APP_CSS);
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
            open_drop_zone_window(app);
        });
    } else if mirror_only {
        app.connect_activate(move |app| {
            adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
            let display = gdk::Display::default().expect("Could not connect to a display");
            let provider = gtk::CssProvider::new();
            provider.load_from_data(APP_CSS);
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
            let title = if !mirror_title.is_empty() {
                mirror_title.clone()
            } else if !mirror_pkg.is_empty() {
                mirror_pkg.clone()
            } else {
                "Phone Screen".to_string()
            };
            open_cast_window(app, &title, &mirror_pkg, mirror_cid);
        });
    } else {
        app.connect_activate(build_ui);
    }
    app.run_with_args::<&str>(&[]);
}
