# O+ Connect 17.100.15 — Architecture & Reverse-Engineering Notes

Workspace: `/home/rei/Downloads/oplus-connect-linux`
Target Phone: `PKG110` (ColorOS 17, stock unmodified APKs pulled read-only via ADB)
Reference Clients Inspected:
- macOS: `OplusConnect_17.100.15_x64_export_261127224536_be6f75bad1.dmg` (`O+Connect.app`)
- Windows: `OplusConnectSetup_17.100.15_export_261211202930_6f5af06.exe`
- Android (stock, read-only copies): `OPSynergy.apk`, `AccessoryFramework.apk`, `HeyCast.apk`, `MyDevices.apk`, `OShare.apk`

---

## 1. High-Level Architecture (Observed)

Both macOS and Windows O+ Connect `17.100.15` share the exact same layered architecture:

```
┌─────────────────────────────────────────────────────────────┐
│  Desktop UI: Electron + Vue (resources/app.asar)            │
│  Product: com.oplus.devicespace ("O+ Connect")              │
│  Entry: background.js + Vue renderer pages                  │
└──────────────────────────┬──────────────────────────────────┘
                           │ N-API (neon-bridge/index.node)
                           │ + Local IPC socket / named pipe
┌──────────────────────────▼──────────────────────────────────┐
│  Core Daemon: dsp-service (Rust + Tokio)                    │
│  - macOS: Resources/daemon/O+Connect Service (38 MB Mach-O) │
│  - Windows: daemon/devicespace.exe (22 MB PE)               │
│  - IPC: /tmp/oplus-dsp-ipc/* (macOS)                        │
│         \\.\pipe\devicespace_sdk_ipc (Windows)              │
└──────────┬──────────────────────────────┬───────────────────┘
           │                              │
           ▼                              ▼
┌──────────────────────────┐   ┌──────────────────────────────┐
│  Transport / Discovery   │   │  Media / Feature Processes   │
│  - mDNS (built-in Rust)  │   │  - phoneCast.exe (Qt cast)   │
│  - BLE ("senseless")     │   │  - screenshare.exe           │
│  - USB (ADB forward)     │   │  - OShare transfer SDK       │
│  - Heartbeat TCP :10155  │   │  - Audio loopback (BlackHole │
│  - SCP / CPROT / Databus │   │    on macOS -> PipeWire)     │
└──────────┬───────────────┘   └──────────────────────────────┘
           │ Wi-Fi LAN / Wi-Fi Direct / BLE / USB
           ▼
┌─────────────────────────────────────────────────────────────┐
│  Stock ColorOS 17 Phone (Unmodified)                        │
│  - OPSynergy.apk (com.oplus.linker)                         │
│  - AccessoryFramework.apk (com.heytap.accessory)            │
│    └─ libinterconnect.so (Rust interconnect core)           │
│  - HeyCast.apk (com.oplus.cast)                             │
│  - OShare.apk (com.coloros.oshare)                          │
│  - MyDevices.apk (com.heytap.mydevices)                     │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Key Modules Discovered in `O+Connect Service` (macOS Mach-O)

The macOS binary retains ~340 first-party Rust source paths, revealing the exact internal module structure:

- **`dsp-service`**: `main.rs`, `ipc/dispatcher.rs`
- **`framework/connectivity`**:
  - `discovery/`: `discovery_proxy.rs`, `discovery_cloud.rs`, `discovery_device_cache.rs`, `discovery_history.rs`
  - `qr/`: `manager.rs`, `mac_worker.rs`, `utils.rs`
  - `core/`: `connection_service.rs`, `connection_schedule.rs`, `databus_proxy.rs`, `resources_server.rs`
  - `bridge/`: `agent_bridge.rs`, `connection_bridge.rs`, `databus_bridge.rs`, `discovery_bridge.rs`, `ga_bridge.rs`, `qoe_bridge.rs`
  - `d2d/`: `data_sync_service.rs`
  - `senseless/`: BLE/account/network/screen/notification observers + auto-reconnect state machine
  - `usb/`: `session_manager.rs`, `usb_proxy.rs` (uses ADB `host:forward` / `host:devices`)
- **`framework/clipboard`**: JSON-based clipboard sync (`common_json.rs`, `common_strategy.rs`, `clipboard_manager.rs`)
- **`framework/notification`**: `notification_manager.rs`
- **`framework/oshare` / `remotefile` / `fileservice` / `dragservice` / `fileprovider`**: file transfer, drag-and-drop, remote file browsing
- **`framework/audio`**: audio loopback (`BlackHole2ch.driver` on macOS -> native PipeWire virtual sink on Linux)
- **`framework/device` & `framework/account`**: device identity (`proto_device_id`, `serial_number`, `model`, `os`)

---

## 3. Initial Wire-Protocol Facts Observed

- **Heartbeat TCP server:** `0.0.0.0:10155` (`connection::heartbeat::tcp_server`, ping/pong)
- **Protocol stack names:** `SCP` (`scp_addressing`, `ServiceDiscoveryProtocol`, `LinkDetection`, `RouteSwitch`), `CPROT`, `NDSF-OIPC`, `databus`
- **QR code pairing URLs (regional):**
  - `https://pcassistant-account-cn.oppo.com/{heytap,oneplus}`
  - `https://pc-assistant-{in,sg,eu,us}.allawnos.com/{heytap,oneplus}`
- **Event bus (UI <-> Daemon):** JSON callbacks over local IPC (`databus_callback`, `connect_callback`, `usb_state_callback`, `remote_device_name_change_callback`, `local_device_name_change_callback`, `onPeerAccountStateChanged`, `onPeerCellularStateChanged`)
- **OShare TLS bundle (macOS):** `OshareLibBundle.bundle/{server-cert.pem, server-key.pem}` (Windows: `dotnetty.com.pfx` + `OShareTransferSDK.dll` / `OShareCommonSDK.dll` .NET assemblies)

---

## 4. Next Deep-Dive Targets (Phase 1B -> Phase 2)

1. **Discovery & Pairing Handshake:** Exact mDNS TXT records, QR payload format, BLE advertisement payload, and SCP/CPROT key exchange (check `libomes_srp_si.so` / `OPSynergy.apk` + `AccessoryFramework.apk`).
2. **Databus Framing & Topics:** Exact binary/protobuf/JSON framing on top of the session socket for clipboard, notifications, device status, and app list.
3. **File Transfer & OShare:** Decompile `OShareCommonSDK.dll` / `OShareTransferSDK.dll` + `OShare.apk` for exact transfer protocol.
4. **Screen Mirroring / Multi-App Cast:** Inspect `phoneCast.exe` + `HeyCast.apk` / `OPSynergy.apk` for RTSP/RTP/custom video stream + input control protocol.
5. **Phase 2 Milestone:** Build a clean-room Rust daemon (`oplus-connectd`) that discovers and completes a live QR/LAN pairing + heartbeat + clipboard sync with the stock PKG110 phone.
