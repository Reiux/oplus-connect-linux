<div align="center">

# O+ Connect for Linux

**Native Linux companion for OPPO, OnePlus, and realme phones running ColorOS.**

<p align="center">
  <a href="#requirements"><img src="https://img.shields.io/badge/platform-Linux%20x86__64-blue.svg" height="20" alt="Platform" /></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/display-Wayland%20%2F%20X11-informational.svg" height="20" alt="Wayland" /></a>
  <a href="#architecture"><img src="https://img.shields.io/badge/backend-Rust%20%2B%20GTK4-orange.svg" height="20" alt="Rust" /></a>
  <a href="#what-works"><img src="https://img.shields.io/badge/ColorOS-15%20%2F%2016%20%2F%2017-0066FF.svg" height="20" alt="ColorOS" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" height="20" alt="MIT License" /></a>
</p>

[Features](#what-works) · [Requirements](#requirements) · [Installation](#installation) · [Usage](#usage) · [Updating](#updating) · [Uninstalling](#uninstalling) · [Troubleshooting](#troubleshooting)

</div>

---

O+ Connect for Linux brings OPPO's O+ Connect ecosystem to Linux desktops. It speaks ColorOS's native OAF, SCP/UKEY2, DataBus, OShare, and Odmf WebRTC protocols from a Rust daemon (`oplus-connectd`), loads the official O+ Connect frontend through a Linux Electron shim, and renders screen casting in a GTK4 window backed by GStreamer VA-API hardware decoding.

## Preview

| Main Window | Screen Mirroring (GTK4) |
| :---: | :---: |
| ![Main Window](docs/screenshots/main-window.png) | ![Cast Window](docs/screenshots/cast-window.png) |

## What works

| Feature | Details |
| :--- | :--- |
| **Pairing & discovery** | QR code pairing, BLE Peripheral + Central discovery (`0x079A` / `FD70`), LAN discovery, and automatic LAN reconnect after first pair. |
| **Screen mirroring** | Hardware-decoded H.264 over WebRTC (`vah264dec`), full mouse, keyboard, scroll wheel, and touchpad pinch-to-zoom input, plus portrait/landscape auto-fit. |
| **Multi-window app casting** | Cast multiple phone apps in separate floating windows with dynamic `720x1600` scaling under multi-window load and automatic restoration to full quality when back to one window. |
| **Remote wake & OLED off** | Casting while your phone is asleep wakes it over native ReverseControl so you can enter your PIN; after unlock, ColorOS `CastManagerService` turns the physical OLED off without locking the phone. |
| **Cast audio** | Automatic PipeWire routing via `scrcpy` raw PCM over USB (`20ms/8ms`) or Wireless ADB (`40ms/10ms`), with automatic Bluetooth A2DP Sink fallback when ADB is unavailable. |
| **File transfers & WebDAV** | High-speed OShare transfers in both directions, drag-and-drop onto the cast window or floating drop zone, and a local WebDAV share at `webdav://127.0.0.1:46899/`. |
| **Clipboard & notifications** | Two-way text clipboard sync, phone screenshot sync to the Wayland clipboard (`MaterialFlow`), and desktop notification forwarding. |
| **Cast tools** | macOS-style cast titlebar, auto-hiding Back / Home / Recents pill, `Alt+A` PNG screenshots (`~/Pictures/O+Connect/`), and an optional `WASD` + `Space/J/K/L` game keymap. |

## Architecture

```text
┌─────────────────────────────────┐      UDS IPC       ┌──────────────────────────────────┐
│  Official O+ Connect Frontend   │ ◄────────────────► │   oplus-connectd (Rust daemon)   │
│  (Linux Electron Shim + WebDAV) │   /tmp/oplus-*     │  OAF · SCP/UKEY2 · DataBus · BLE │
└─────────────────────────────────┘                    │  OShare · Odmf WebRTC · Audio    │
                                                       └────────────────┬─────────────────┘
                                                                        │ H.264 Unix socket
                                                                        ▼
                                                       ┌──────────────────────────────────┐
                                                       │    oplus-connect-ui (GTK4/Adw)   │
                                                       │  GStreamer vah264dec · GPU draw  │
                                                       └──────────────────────────────────┘
```

- **`crates/oplus-connectd`**: Rust backend handling discovery, pairing, encrypted DataBus/OShare channels, WebRTC H.264 transport, ReverseControl input, and PipeWire/Bluetooth/ADB audio supervision.
- **`crates/oplus-connect-ui`**: Native GTK4 + libadwaita cast window and floating drop zone with zero-copy GStreamer `MappedBuffer` frame handoff.
- **`linux-electron-shim`**: Relocatable Electron wrapper (`launcher.js`, `neon-bridge-shim.js`, `renderer-preload.js`) that bridges macOS IPC and native-addon calls to `oplus-connectd`.

## Requirements

- Rust toolchain (`cargo`)
- Node.js (`node`, `npm`, `npx`)
- `7z` (`p7zip`), `python3`, `ffmpeg`, `wl-clipboard` (Wayland)
- GTK4, libadwaita, WebKitGTK 6, GStreamer (`base`, `good`, `bad`, `va`)
- Optional: `scrcpy` and `adb` for wired/wireless raw PCM cast audio

**Arch / CachyOS**

```bash
sudo pacman -S --needed rust nodejs npm p7zip python ffmpeg wl-clipboard \
  gtk4 libadwaita webkitgtk-6.0 gstreamer gst-plugins-base gst-plugins-good \
  gst-plugins-bad gst-plugin-va scrcpy android-tools
```

**Fedora**

```bash
sudo dnf install rust cargo nodejs npm p7zip p7zip-plugins python3 ffmpeg wl-clipboard \
  gtk4-devel libadwaita-devel webkitgtk6.0-devel gstreamer1-devel \
  gstreamer1-plugins-base-devel gstreamer1-plugins-good gstreamer1-plugins-bad-free \
  gstreamer1-vaapi android-tools
```

**Ubuntu / Debian**

```bash
sudo apt install cargo nodejs npm p7zip-full python3 ffmpeg wl-clipboard \
  libgtk-4-dev libadwaita-1-dev libwebkitgtk-6.0-dev libgstreamer1.0-dev \
  libgstreamer-plugins-base1.0-dev gstreamer1.0-plugins-good gstreamer1.0-plugins-bad \
  gstreamer1.0-vaapi adb
```

## Installation

This repository contains no proprietary OPPO binaries or frontend assets. Download the official macOS `O+Connect.dmg` installer from [connect.oppo.com](https://connect.oppo.com/), then run the installer script:

```bash
git clone https://github.com/reiux/oplus-connect-linux.git
cd oplus-connect-linux
chmod +x install.sh
./install.sh --dmg ~/Downloads/O+Connect.dmg
```

`install.sh` unpacks the official frontend and cast icons locally, installs the Electron runtime, builds `oplus-connectd` and `oplus-connect-ui` in release mode, and installs everything into `~/.local/share/oplus-connect` with a launcher at `~/.local/bin/oplus-connect` and a desktop entry at `~/.local/share/applications/oplus-connect.desktop`. Full installer output is logged to `/tmp/oplus-connect-install.log`.

### Optional: wired USB TUN mode

To use wired USB networking without enabling Android USB tethering, grant `CAP_NET_ADMIN` to the installed daemon binary once:

```bash
sudo setcap cap_net_admin+ep ~/.local/share/oplus-connect/bin/oplus-connectd
```

## Usage

- **Launch**: Open **O+ Connect** from your application menu or run `oplus-connect` in a terminal.
- **First-time pairing**: Click **+ Add device** in O+ Connect and scan the QR code from your phone (**Settings -> Connection & sharing -> Multi-Screen Connect**). Once paired, your phone reconnects automatically over LAN.
- **Cast shortcuts**:
  - `Alt+A`: Save a PNG screenshot of the cast window to `~/Pictures/O+Connect/`.
  - `Esc`: Back (in cast window) or close the tray mini-window.
  - Hover the bottom edge of the cast window to reveal Back / Home / Recents (or click the pin icon in the titlebar to keep it visible).
  - Open the `...` menu in the cast titlebar to switch audio output (`PC` / `Phone` / `Both`), rotate orientation, or toggle the `WASD` game keymap.
- **File manager access**: Open `webdav://127.0.0.1:46899/` in Dolphin or Nautilus to browse `~/Downloads/O+Connect/` and auto-upload dropped files to your phone.

## Updating

Pull the latest changes and re-run `install.sh`. Your paired devices and settings in `~/.config/` are preserved:

```bash
git pull
./install.sh --dmg ~/Downloads/O+Connect.dmg
```

## Uninstalling

Remove the installed binaries, launcher, and desktop entry:

```bash
rm -rf ~/.local/share/oplus-connect \
  ~/.local/bin/oplus-connect \
  ~/.local/share/applications/oplus-connect.desktop \
  ~/.local/share/icons/hicolor/256x256/apps/oplus-connect.png \
  ~/.config/autostart/oplus-connect.desktop
```

To also wipe saved logins and paired device keys:

```bash
rm -rf ~/.config/O+Connect ~/.config/oplus-connect-linux-electron ~/.config/oplus-connect-linux
```

## Troubleshooting

- **Daemon logs**: `tail -f /tmp/oplus-connectd.log`
- **Frontend logs**: Quit O+ Connect from the system tray, then run `oplus-connect 2>&1 | tee /tmp/oplus-electron.log`.
- **Audio logs**: `journalctl --user -u pipewire -u wireplumber -n 50 --no-pager`
- **Bluetooth A2DP stuttering on combo Wi-Fi/BT cards**: If your laptop uses a shared Wi-Fi/BT radio (such as Realtek RTL8852AE), restricting BlueZ A2DP codecs to `sbc_xq` / `sbc` / `aac` / `aptx` and raising `bluez5.decode-buffer.latency` in `~/.config/wireplumber/wireplumber.conf.d/` prevents dropouts during 60fps Wi-Fi casting.

## Known limits

- Some ColorOS port ROMs lack OPPO's vendor `AUDIO_DEVICE_OUT_IP` HAL, causing native WebRTC Opus audio to arrive silent. The daemon automatically falls back to `scrcpy` raw PCM audio (when ADB is connected) or Bluetooth A2DP Sink.
- Android's audio policy cannot output to Bluetooth A2DP and the phone speaker simultaneously.
- **Keyboard & Mouse Sharing** (moving your cursor off-screen onto a nearby tablet/phone without casting, similar to Universal Control) and **Screen Extension** (using a tablet as a second display) are not yet implemented. Keyboard and mouse input inside the screen mirroring window works normally.
- Sunlogin remote desktop, UWB handoff, and Xiaobu AI are not implemented.

## Disclaimer

This is an independent, clean-room Linux compatibility project and is not affiliated with or endorsed by OPPO, OnePlus, or realme. Users must supply their own copy of the official macOS `O+Connect.dmg` installer from OPPO.

## License

Licensed under the [MIT License](LICENSE).
