//! Clean-room Linux JS shim for O+ Connect's `neon-bridge/index.node` + `/tmp/oplus-dsp-ipc` HTTP-over-UDS server.
//! Bridges macOS `O+Connect.app` Electron frontend calls to our Rust `oplus-connectd` daemon.

const fs = require("fs");
const http = require("http");
const net = require("net");
const os = require("os");
const path = require("path");
const { spawn, execFile } = require("child_process");

const CTRL_SOCK = "/tmp/oplus-connectd.sock";
const OSHARE_SOCK = "/tmp/oplus-connectd-oshare.sock";
const DATABUS_SOCK = "/tmp/oplus-connectd-databus.sock";
const DSP_IPC_SOCK = "/tmp/oplus-dsp-ipc";
const CAST_IPC_SOCK = "/tmp/oplus-cast-ipc";
const listeners = new Map();
let dspServerStarted = false;
let castServerStarted = false;
const agentConnectCbs = [];
const agentDisconnectCbs = [];
const agentMsgCbs = [];
const networkPermCbs = [];
const activeNotifs = new Map();
let activeUsbSerial = null;

function setupUsbAdbTunnels(serial, cb) {
  const { execFile } = require("child_process");
  const cmds = [
    ["-s", serial, "reverse", "tcp:46890", "tcp:46890"],
    ["-s", serial, "reverse", "tcp:10155", "tcp:10155"],
    ["-s", serial, "reverse", "tcp:47888", "tcp:47888"],
    ["-s", serial, "reverse", "tcp:48888", "tcp:48888"],
    ["-s", serial, "reverse", "tcp:46888", "tcp:46888"],
    ["-s", serial, "forward", "tcp:11152", "tcp:10152"],
    ["-s", serial, "forward", "tcp:8080", "tcp:8080"],
    ["-s", serial, "forward", "tcp:8111", "tcp:8111"],
  ];
  let idx = 0;
  const next = () => {
    if (idx >= cmds.length) {
      console.log(`[neon-shim] Configured USB ADB tunnels (reverse 10155,47888,48888,46888; forward 11152->10152, 8111) for ${serial}`);
      if (typeof cb === "function") cb();
      return;
    }
    const args = cmds[idx++];
    execFile("adb", args, { timeout: 3000 }, () => next());
  };
  next();
}

function emitUsbState(serial, state) {
  const remote = getRemoteDeviceObj();
  emitEvent("usb_state_callback", {
    device_id: remote.device_id || "04810748FDFF",
    device_name: remote.device_name || "Rei's REDMI Turbo 3",
    device_type: 8,
    connect_type: 128,
    usb_serial: serial || "",
    usb_link_state: state,
  });
}

// Poll for USB-attached Android devices (serial without `:` = wired USB, not wireless ip:port)
setInterval(() => {
  const { execFile } = require("child_process");
  execFile("adb", ["devices"], { timeout: 2000 }, (err, stdout) => {
    if (err || !stdout) return;
    const usbSerial =
      stdout
        .split(/\r?\n/)
        .slice(1)
        .map((l) => l.trim().split(/\s+/))
        .find((parts) => parts.length >= 2 && parts[1] === "device" && !parts[0].includes(":"))?.[0] || null;

    if (usbSerial && usbSerial !== activeUsbSerial) {
      activeUsbSerial = usbSerial;
      setupUsbAdbTunnels(usbSerial);
      emitUsbState(usbSerial, "LogicConnected");
    } else if (!usbSerial && activeUsbSerial) {
      const prev = activeUsbSerial;
      activeUsbSerial = null;
      emitUsbState(prev, "Disconnected");
    }
  });
}, 2500);
let oshareClient = null;
let databusClient = null;
const osharePendingQueue = [];
const databusReplayBuffer = [];
const whiteListedApps = new Set();
const discoveredAgents = new Map();
let lastBatteryInfo = null;

function buildAgentFoundPayload(msg) {
  const pdid = String(msg.protcol_device_id || msg.device_id || "").trim().toUpperCase();
  const rawAddr = String(msg.connect_address || "").trim();
  const ip = String(msg.ip || (rawAddr ? rawAddr.split(":")[0] : "")).trim();
  const port = Number(msg.port) || Number(rawAddr.includes(":") ? rawAddr.split(":")[1] : 0) || 10152;
  const connectAddress = rawAddr || (ip ? `${ip}:${port}` : "");
  const rawDt = Number(msg.device_type);
  const deviceType = !rawDt || rawDt === 1 ? 8 : rawDt;
  return {
    protcol_device_id: pdid,
    device_id: pdid,
    device_name: msg.device_name || "O+ Device",
    device_type: deviceType,
    connect_address: connectAddress,
    ip,
    port,
    is_same_account: Boolean(msg.is_same_account !== undefined ? msg.is_same_account : msg.paired),
    model_id: msg.model_id || "",
    ble_mac: msg.ble_mac || "",
    source: msg.source || "",
  };
}

function handleAgentFoundEvent(msg) {
  const payload = buildAgentFoundPayload(msg);
  if (!payload.protcol_device_id) return;
  discoveredAgents.set(payload.protcol_device_id, payload);
  console.log(
    `[neon-shim] agent_found -> onAgentFound: ${payload.device_name} (${payload.protcol_device_id}) @ ${payload.connect_address || payload.ble_mac}`
  );
  emitEvent("onAgentFound", payload);
}

function handleAgentLostEvent(msg) {
  const pdid = String(msg.protcol_device_id || msg.device_id || "").trim().toUpperCase();
  if (!pdid) return;
  discoveredAgents.delete(pdid);
  console.log(`[neon-shim] agent_lost -> onAgentLost: ${pdid}`);
  emitEvent("onAgentLost", { protcol_device_id: pdid, device_id: pdid });
}

function replayDiscoveredAgents() {
  if (discoveredAgents.size === 0) return;
  for (const payload of discoveredAgents.values()) {
    emitEvent("onAgentFound", payload);
  }
}
let uiDisconnected = false;
let disconnectLogOffset = 0;

const STATE_FILE = "/tmp/oplus-connectd-state.json";
let lastLiveConnected = false;

function getDaemonLiveState() {
  try {
    if (!fs.existsSync(STATE_FILE)) return { connected: false, peer: "" };
    const st = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    return { connected: Boolean(st && st.connected), peer: (st && st.peer) || "" };
  } catch (_) {
    return { connected: false, peer: "" };
  }
}

function isDaemonLiveConnected() {
  return getDaemonLiveState().connected;
}

function isUsbLiveConnected() {
  const st = getDaemonLiveState();
  return st.connected && st.peer === "127.0.0.1";
}

function emitUiConnected(reason) {
  uiDisconnected = false;
  lastLiveConnected = true;
  const remote = getRemoteDeviceObj();
  console.log(`[neon-shim] Emitting connect_callback onConnected (${reason}) ->`, remote.device_name);
  emitEvent("connect_callback", {
    event: "onConnected",
    data: remote,
  });
  for (const cb of agentConnectCbs) {
    try {
      cb(remote.device_id, 1, remote.lan_ip);
    } catch (_) {}
  }
  if (lastBatteryInfo) {
    setTimeout(() => {
      emitEvent("onPeerDeviceInfoChanged", {
        device_id: remote.device_id || "04810748FDFF",
        batteryInfo: lastBatteryInfo,
      });
    }, 600);
  }
}

function emitUiDisconnected(reason) {
  lastLiveConnected = false;
  stopMirrorWindow("", true);
  const remote = getRemoteDeviceObj();
  console.log(`[neon-shim] Emitting connect_callback onDisconnected (${reason}) ->`, remote.device_name);
  emitEvent("connect_callback", {
    event: "onDisconnected",
    data: remote,
  });
  for (const cb of agentDisconnectCbs) {
    try {
      cb(remote.device_id, 1);
    } catch (_) {}
  }
}

// Watch daemon log for (1) QR reconnects after user Disconnect and
// (2) clicks on the rich Linux D-Bus notification ("Open on Phone") -> trigger Electron's click callback
let notifWatchOffset = 0;
try {
  if (fs.existsSync("/tmp/oplus-connectd.log")) {
    notifWatchOffset = fs.statSync("/tmp/oplus-connectd.log").size;
  }
} catch (_) {}

setInterval(() => {
  try {
    const logPath = "/tmp/oplus-connectd.log";
    if (!fs.existsSync(logPath)) return;
    const st = fs.statSync(logPath);
    if (st.size < notifWatchOffset) notifWatchOffset = 0;
    if (st.size > notifWatchOffset) {
      const fd = fs.openSync(logPath, "r");
      const len = Math.min(st.size - notifWatchOffset, 65536);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, notifWatchOffset);
      fs.closeSync(fd);
      const chunk = buf.toString("utf8");
      notifWatchOffset = st.size;

      // Forward "Open on Phone" click from the rich daemon notification into Electron's click handler
      const re = /Linux notification clicked -> notifying phone:\s*(.+)/g;
      let m;
      while ((m = re.exec(chunk)) !== null) {
        const androidKey = m[1].trim();
        const pkgFromKey = androidKey.split("|")[1] || "";
        let matchedKey = null;
        let matchedEntry = activeNotifs.get(androidKey);
        if (matchedEntry) {
          matchedKey = androidKey;
        } else if (pkgFromKey) {
          // background.js remaps `key` to an internal ID before calling createNotification, so match by pkgName!
          for (const [k, ent] of activeNotifs.entries()) {
            if (ent && ent.data && ent.data.pkgName === pkgFromKey) {
              matchedKey = k;
              matchedEntry = ent;
            }
          }
        }
        if (matchedEntry && typeof matchedEntry.cb === "function") {
          activeNotifs.delete(matchedKey);
          const appLabel =
            (matchedEntry.data && matchedEntry.data.headerView && matchedEntry.data.headerView.label) ||
            pkgFromKey;
          if (whiteListedApps.size > 0 && pkgFromKey && !whiteListedApps.has(pkgFromKey)) {
            console.log("[neon-shim] Rich notification clicked (non-whitelisted app) -> full-screen cast:", appLabel);
            launchMirrorWindow("", appLabel);
          } else {
            console.log("[neon-shim] Rich notification clicked -> invoking Electron click cb:", matchedKey, pkgFromKey);
            try {
              matchedEntry.cb(JSON.stringify({ key: matchedKey, event: "click" }));
            } catch (_) {}
          }
        } else if (pkgFromKey) {
          const usePkg = whiteListedApps.size > 0 && !whiteListedApps.has(pkgFromKey) ? "" : pkgFromKey;
          console.log("[neon-shim] Rich notification clicked -> launching cast directly:", usePkg || "(full-screen fallback)");
          launchMirrorWindow(usePkg, pkgFromKey);
        }
      }

      if (uiDisconnected && (chunk.includes("Interactive CLI ready!") || chunk.includes("OAF Handshake") || chunk.includes("UKEY2 HANDSHAKE SUCCEEDED"))) {
        emitUiConnected("qr_or_reconnect");
      }
    }

    // Track real live OAF TCP connection state from `oplus-connectd`
    const liveNow = isDaemonLiveConnected();
    if (liveNow && !lastLiveConnected && listeners.has("connect_callback")) {
      emitUiConnected("oaf_live");
    } else if (!liveNow && lastLiveConnected && listeners.has("connect_callback")) {
      emitUiDisconnected("oaf_dropped");
    }
  } catch (_) {}
}, 400);

function dispatchDatabusMsg(msg) {
  let topicMessage = msg.topic_message;
  try {
    const inner = JSON.parse(topicMessage);
    if (inner && inner.key === "http_msg" && inner.value && isUsbLiveConnected()) {
      const hv = typeof inner.value === "string" ? JSON.parse(inner.value) : inner.value;
      if (hv && typeof hv === "object") {
        const httpPort = Number(hv.port) || 8080;
        if (activeUsbSerial) {
          execFile("adb", ["-s", activeUsbSerial, "forward", `tcp:${httpPort}`, `tcp:${httpPort}`], () => {});
        }
        hv.ip = "127.0.0.1";
        inner.value = typeof inner.value === "string" ? JSON.stringify(hv) : hv;
        topicMessage = JSON.stringify(inner);
        console.log(`[neon-shim] Rewrote USB http_msg -> 127.0.0.1:${httpPort}`);
      }
    }
  } catch (_) {}
  emitEvent("databus_callback", {
    event: "on_topic_received",
    topic_name: msg.topic_name,
    topic_message: topicMessage,
    device_id: "04810748FDFF",
  });
  try {
    const inner = JSON.parse(topicMessage);
    if (inner && inner.key === "batteryInfo" && inner.value) {
      lastBatteryInfo = typeof inner.value === "string" ? inner.value : JSON.stringify(inner.value);
      emitEvent("onPeerDeviceInfoChanged", {
        device_id: "04810748FDFF",
        batteryInfo: lastBatteryInfo,
      });
    }
    if (inner && inner.key === "all_white_app" && inner.value) {
      try {
        const list = typeof inner.value === "string" ? JSON.parse(inner.value) : inner.value;
        if (Array.isArray(list)) {
          whiteListedApps.clear();
          for (const item of list) {
            const p = typeof item === "string" ? item : (item && (item.packageName || item.pkgName || item.componentName));
            if (p) whiteListedApps.add(p);
          }
        }
      } catch (_) {}
    }
    if (inner && inner.key === "cast_ability_sync" && inner.value) {
      try {
        const v = typeof inner.value === "string" ? JSON.parse(inner.value) : inner.value;
        if (v && v.msg_cmd === "not_in_whitelist") {
          const cid = Number(v.client_id) || 0;
          console.log(`[neon-shim] App not in ColorOS per-app whitelist (cid=${cid}) -> falling back to full-screen cast`);
          sendDaemonCmd(`cast --cid ${cid}`);
        }
      } catch (_) {}
    }
  } catch (_) {}
}

function connectDatabusBridge() {
  if (databusClient && !databusClient.destroyed) return;
  const sock = net.createConnection(DATABUS_SOCK, () => {
    console.log("[neon-shim] Connected to oplus-connectd DataBus bridge");
    databusClient = sock;
  });
  let buf = "";
  sock.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg && msg.event === "agent_found") {
          handleAgentFoundEvent(msg);
          continue;
        }
        if (msg && msg.event === "agent_lost") {
          handleAgentLostEvent(msg);
          continue;
        }
        if (
          msg.topic_message &&
          (msg.topic_message.includes("all_recent_app") ||
            msg.topic_message.includes("batteryInfo") ||
            msg.topic_message.includes("switchStatus") ||
            msg.topic_message.includes("http_msg"))
        ) {
          if (databusReplayBuffer.length > 16) databusReplayBuffer.shift();
          databusReplayBuffer.push(msg);
        }
        dispatchDatabusMsg(msg);
      } catch (e) {
        console.error("[neon-shim] databus bridge parse error:", e);
      }
    }
  });
  sock.on("error", () => {});
  sock.on("close", () => {
    if (databusClient === sock) databusClient = null;
    setTimeout(connectDatabusBridge, 1500);
  });
}
connectDatabusBridge();

function connectOshareBridge() {
  if (oshareClient && !oshareClient.destroyed) return;
  const sock = net.createConnection(OSHARE_SOCK, () => {
    console.log("[neon-shim] Connected to oplus-connectd OShare raw JSON bridge");
    oshareClient = sock;
    while (osharePendingQueue.length > 0) {
      const msg = osharePendingQueue.shift();
      sock.write(msg + "\n");
    }
  });
  let buf = "";
  sock.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let outLine = line;
      if (line.includes('"init.connected"')) {
        try {
          const obj = JSON.parse(line);
          if (obj && obj.result && obj.result.port && (isUsbLiveConnected() || !obj.result.ip)) {
            const p = Number(obj.result.port);
            if (p > 0 && activeUsbSerial) {
              try {
                require("child_process").execFileSync("adb", ["-s", activeUsbSerial, "forward", `tcp:${p}`, `tcp:${p}`], { timeout: 2000 });
                console.log(`[neon-shim] Forwarded USB OShare HTTPS port ${p} -> 127.0.0.1:${p}`);
              } catch (e) {
                console.warn(`[neon-shim] Failed forwarding USB OShare port ${p}:`, e.message);
              }
            }
            obj.result.ip = "127.0.0.1";
            outLine = JSON.stringify(obj);
          }
        } catch (_) {}
        for (const cb of agentConnectCbs) {
          try {
            cb("04810748FDFF");
          } catch (_) {}
        }
      }
      for (const cb of agentMsgCbs) {
        try {
          cb(outLine);
        } catch (e) {
          console.error("[neon-shim] agentMsgCb error:", e);
        }
      }
    }
  });
  sock.on("error", () => {});
  sock.on("close", () => {
    if (oshareClient === sock) oshareClient = null;
    setTimeout(connectOshareBridge, 1500);
  });
}
connectOshareBridge();

function emitEvent(eventName, payload) {
  const cbs = listeners.get(eventName) || [];
  // `onAgentFound` is forwarded unparsed to the renderer (`e["protcol_device_id"]`),
  // while `onAgentLost` and other callbacks call `JSON.parse(e)` on a string.
  const arg =
    eventName === "onAgentFound" && payload && typeof payload === "object"
      ? payload
      : typeof payload === "string"
      ? payload
      : JSON.stringify(payload);
  for (const cb of cbs) {
    try {
      cb(arg);
    } catch (e) {
      console.error(`[neon-shim] listener error for ${eventName}:`, e);
    }
  }
}

function sendDaemonCmd(cmd) {
  return new Promise((resolve) => {
    const sock = net.createConnection(CTRL_SOCK, () => {
      sock.write(cmd + "\n");
      sock.end();
      resolve(true);
    });
    sock.on("error", () => resolve(false));
  });
}

function getLocalLanIp() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const info of list || []) {
      if (info.family === "IPv4" && !info.internal && info.address.startsWith("192.168.")) {
        return info.address;
      }
    }
  }
  return "192.168.1.138";
}

function loadPairedDevice() {
  try {
    const p = path.join(os.homedir(), ".config", "oplus-connect-linux", "paired_devices.json");
    const raw = JSON.parse(fs.readFileSync(p, "utf8"));
    const map = raw && raw.devices && typeof raw.devices === "object" ? raw.devices : raw;
    const first = Array.isArray(map) ? map[0] : Object.values(map)[0];
    if (first && typeof first === "object") return first;
  } catch (_) {}
  return null;
}

function isUsbTunLiveConnected() {
  const st = getDaemonLiveState();
  return st.connected && typeof st.peer === "string" && st.peer.startsWith("172.31.");
}

function getRemoteDeviceObj() {
  const dev = loadPairedDevice();
  const st = getDaemonLiveState();
  const usbLoopback = st.connected && st.peer === "127.0.0.1";
  const usbTun = st.connected && typeof st.peer === "string" && st.peer.startsWith("172.31.");
  const localIp = usbTun ? "172.31.192.1" : usbLoopback ? "127.0.0.1" : getLocalLanIp();
  const remoteIp = usbTun ? st.peer : usbLoopback ? "127.0.0.1" : ((dev && dev.last_ip) || "192.168.1.133");
  return {
    device_id: (dev && dev.device_id) || "04810748FDFF",
    deviceId: (dev && dev.device_id) || "04810748FDFF",
    device_name: (dev && dev.device_name) || "Rei's REDMI Turbo 3",
    deviceName: (dev && dev.device_name) || "Rei's REDMI Turbo 3",
    device_type: 8,
    deviceType: 8,
    model_id: (dev && dev.model_id) || "2B1488",
    modelId: (dev && dev.model_id) || "2B1488",
    lan_ip: `${remoteIp}:10152`,
    device_address: remoteIp,
    local_ip: localIp,
    connect_type: (usbTun || usbLoopback) ? 128 : 1,
    is_connected: fs.existsSync(CTRL_SOCK),
    brand: "OnePlus",
    os_version: "ColorOS 17",
  };
}

function getConfiguredDeviceName() {
  try {
    const cfgFile = path.join(os.homedir(), ".config", "oplus-connect-linux-electron", "config.json");
    if (fs.existsSync(cfgFile)) {
      const cfg = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
      const n =
        (cfg.localDeviceInfo && cfg.localDeviceInfo.deviceName) ||
        (cfg.devicePublicData && cfg.devicePublicData.deviceName);
      if (n && typeof n === "string" && n.trim()) return n.trim();
    }
  } catch (_) {}
  return os.hostname() || "Miyabi";
}

function getLocalDeviceObj() {
  const localIp = getLocalLanIp();
  const host = getConfiguredDeviceName();
  return {
    device_id: "001122334455",
    deviceId: "001122334455",
    local_device_id: "001122334455",
    client_device_id: "001122334455",
    device_name: host,
    deviceName: host,
    local_device_name: host,
    device_type: 11,
    lan_ip: localIp,
    local_ip: localIp,
    model_id: "93CA67",
    local_module_id: "93CA67",
  };
}

function getQrInfoJson() {
  try {
    const p = "/tmp/oplus-connectd-qr.json";
    if (fs.existsSync(p)) {
      return fs.readFileSync(p, "utf8").trim();
    }
  } catch (_) {}
  const localIp = getLocalLanIp();
  const host = os.hostname() || "Miyabi";
  return JSON.stringify({
    lan_connect: {
      addr: `${localIp}:10152`,
      ssid: "KATELYN16_5G",
      dvd: "001122334455",
      d_type: 11,
      name: host,
      model: "93CA67",
      ver: 3,
      acc: "000000",
      cp: "mac",
      lang: "en-US",
    },
  });
}

function startDspIpcServer() {
  if (dspServerStarted) return;
  dspServerStarted = true;
  try {
    if (fs.existsSync(DSP_IPC_SOCK)) fs.unlinkSync(DSP_IPC_SOCK);
  } catch (_) {}

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      const urlObj = new URL(req.url || "/", "http://localhost");
      const pathname = urlObj.pathname;
      const paramsB64 = urlObj.searchParams.get("params") || "";
      let decodedParams = "";
      try {
        if (paramsB64) decodedParams = Buffer.from(paramsB64, "base64").toString("utf8");
      } catch (_) {
        decodedParams = paramsB64;
      }

      if (pathname !== "/ping" && pathname !== "/statistics_record") {
        console.log(`[dsp-ipc] ${req.method} ${pathname}`, decodedParams ? decodedParams.slice(0, 180) : "");
      }

      let resp = { status: 0, data: "" };

      if (pathname === "/ping") {
        resp = { status: 0, data: "pong" };
      } else if (pathname === "/get_qr_info") {
        resp = { status: 0, data: getQrInfoJson() };
      } else if (pathname === "/get_local_device") {
        resp = { status: 0, data: JSON.stringify(getLocalDeviceObj()) };
      } else if (pathname === "/get_remote_device") {
        resp = { status: 0, data: JSON.stringify(getRemoteDeviceObj()) };
      } else if (pathname === "/get_channel_local_ip_with_device_id") {
        resp = { status: 0, data: getLocalLanIp() };
      } else if (pathname === "/create_subscribe") {
        if (decodedParams.includes("Oplus_MacConnect") && databusReplayBuffer.length > 0) {
          setTimeout(() => {
            console.log(`[neon-shim] Replaying ${databusReplayBuffer.length} cached DataBus events to Electron`);
            for (const m of databusReplayBuffer) dispatchDatabusMsg(m);
          }, 300);
        }
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/register_app") {
        setTimeout(() => {
          emitEvent("databus_callback", {
            event: "on_register_app_result",
            app_id: 1,
            status: 0,
          });
        }, 50);
        resp = { status: 0, data: JSON.stringify({ app_id: 1 }) };
      } else if (pathname === "/check_local_network_permission") {
        resp = { status: 0, data: JSON.stringify({ granted: true, status: 1 }) };
      } else if (pathname === "/get_feature_enable") {
        resp = { status: 0, data: JSON.stringify({ enable: true, feature_list: [1, 2, 3, 4] }) };
      } else if (pathname === "/start_child_process") {
        // Intercept screen mirror / cast launch from UI!
        if (decodedParams.includes("手机投屏") || decodedParams.includes("cast")) {
          console.log("[dsp-ipc] Starting Linux screen mirror via oplus-connectd!");
          sendDaemonCmd("cast");
        }
        resp = { status: 0, data: JSON.stringify({ pid: 99999 }) };
      } else if (pathname === "/kill_child_process") {
        if (decodedParams.includes("手机投屏") || decodedParams.includes("cast")) {
          sendDaemonCmd("cast stop");
        }
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/request_connection" || pathname === "/accept_connection" || pathname === "/continue_connection") {
        let reqObj = {};
        try {
          reqObj = JSON.parse(decodedParams || body || "{}");
        } catch (_) {}
        uiDisconnected = false;
        if (isDaemonLiveConnected()) {
          emitUiConnected("request_connection_already_live");
        } else {
          const serial = reqObj.usb_serial || activeUsbSerial || "";
          const isUsb = Boolean(serial) || reqObj.connect_type === 128;
          if (isUsb && serial) {
            console.log(`[dsp-ipc] ${pathname} (USB serial=${serial}) -> ensuring ADB tunnels & dialing 127.0.0.1:11152`);
            setupUsbAdbTunnels(serial, () => {
              sendDaemonCmd("connect 127.0.0.1:11152");
            });
          } else {
            const devId = String(reqObj.device_id || reqObj.protcol_device_id || reqObj.deviceId || "").trim().toUpperCase();
            const cached = devId ? discoveredAgents.get(devId) : null;
            const rawTarget = String(reqObj.ip || reqObj.connect_address || (cached && (cached.connect_address || cached.ip)) || "").trim();
            if (rawTarget) {
              const parts = rawTarget.split(":");
              const targetIp = parts[0];
              const targetPort = Number(reqObj.port) || Number(parts[1]) || (cached && cached.port) || 10152;
              console.log(`[dsp-ipc] ${pathname} (LAN ${targetIp}:${targetPort}, id=${devId || "unknown"}) -> sending connect ${targetIp} ${targetPort}`);
              sendDaemonCmd(`connect ${targetIp} ${targetPort}`);
            } else {
              console.log(`[dsp-ipc] ${pathname} -> triggering daemon reconnect`);
              sendDaemonCmd("connect");
            }
          }
        }
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/discovery_query") {
        let qObj = {};
        try {
          qObj = JSON.parse(decodedParams || body || "{}");
        } catch (_) {}
        if (Number(qObj.is) > 0) {
          setTimeout(() => replayDiscoveredAgents(), 100);
        }
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/probe_devices") {
        setTimeout(() => replayDiscoveredAgents(), 100);
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/cancel_connection" || pathname === "/reject_connection") {
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/stop_connection") {
        uiDisconnected = true;
        try {
          const logPath = "/tmp/oplus-connectd.log";
          disconnectLogOffset = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;
        } catch (_) {
          disconnectLogOffset = 0;
        }
        stopMirrorWindow("", true);
        sendDaemonCmd("disconnect");
        const remote = getRemoteDeviceObj();
        console.log("[dsp-ipc] User disconnected -> closed phone SCP session & watching for QR reconnect");
        setTimeout(() => {
          emitEvent("connect_callback", {
            event: "onDisconnected",
            data: remote,
          });
        }, 50);
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/enable_senseless_discovery" || pathname === "/update_senseless_toggle_status") {
        try {
          const obj = JSON.parse(decodedParams || body || "{}");
          const enabled =
            obj.enable !== undefined
              ? Boolean(obj.enable)
              : obj.status !== undefined
              ? Boolean(obj.status)
              : obj.toggle !== undefined
              ? Boolean(obj.toggle)
              : true;
          const cfgPath = path.join(os.homedir(), ".config", "oplus-connect-linux-electron", "config.json");
          let cfg = {};
          if (fs.existsSync(cfgPath)) cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
          cfg.Automaticdeviceconnection = enabled;
          fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
          fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, "\t"), "utf8");
          console.log(`[dsp-ipc] ${pathname} -> Automaticdeviceconnection=${enabled}`);
        } catch (e) {
          console.warn(`[dsp-ipc] ${pathname} error:`, e.message);
        }
        resp = { status: 0, data: "ok" };
      } else if (pathname === "/publish_message" || pathname === "/publish_message_to_device") {
        const payloadText = body || decodedParams;
        try {
          const parsed = JSON.parse(payloadText || "{}");
          const topic = parsed.topic_name || "";
          const msgStr =
            typeof parsed.msg === "string"
              ? parsed.msg
              : parsed.msg
              ? JSON.stringify(parsed.msg)
              : "";
          if (
            topic &&
            msgStr &&
            (topic.includes("SyncNotification") ||
              (topic === "Oplus_MacConnect" && !msgStr.includes('"pcAbility"')))
          ) {
            console.log(`[dsp-ipc] Forwarding DataBus -> ${topic}: ${msgStr.slice(0, 140)}`);
            sendDaemonCmd(`dbus_pub ${topic} ${msgStr}`);
          }
        } catch (_) {}
        resp = { status: 0, data: "ok" };
      } else {
        resp = { status: 0, data: "{}" };
      }

      const json = JSON.stringify(resp);
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(json),
      });
      res.end(json);
    });
  });

  server.listen(DSP_IPC_SOCK, () => {
    console.log("[dsp-ipc] Linux HTTP-over-UDS server listening on", DSP_IPC_SOCK);
  });
  server.on("error", (err) => {
    console.error("[dsp-ipc] server error:", err);
  });
}

const SHORTCUTS_FILE = "/tmp/oplus-connect-shortcuts.json";

function saveShortcuts(obj) {
  if (!obj || typeof obj !== "object") return;
  try {
    let existing = {};
    if (fs.existsSync(SHORTCUTS_FILE)) {
      existing = JSON.parse(fs.readFileSync(SHORTCUTS_FILE, "utf8")) || {};
    }
    const merged = { ...existing, ...obj };
    fs.writeFileSync(SHORTCUTS_FILE, JSON.stringify(merged, null, 2));
    console.log("[cast-ipc] Saved live cast shortcuts ->", SHORTCUTS_FILE, JSON.stringify(merged));
  } catch (e) {
    console.error("[cast-ipc] Failed saving shortcuts:", e);
  }
}
const activeMirrorProcs = new Set();
const castListeners = new Set();
let nextAppCastCid = 1;

function emitCastEvent(obj) {
  const payload = typeof obj === "string" ? obj : JSON.stringify(obj);
  for (const cb of castListeners) {
    try {
      cb(payload);
    } catch (e) {
      console.error("[cast-ipc] castListener error:", e);
    }
  }
}

function stopMirrorWindow(pkg, stopAll = false) {
  const targetPkg = pkg || "";
  for (const entry of Array.from(activeMirrorProcs)) {
    if (stopAll || entry.pkg === targetPkg) {
      try {
        entry.proc.kill("SIGTERM");
      } catch (_) {}
      activeMirrorProcs.delete(entry);
      sendDaemonCmd(`cast stop ${entry.cid}`);
    }
  }
  if (stopAll) {
    sendDaemonCmd("cast stop");
  }
  emitCastEvent({
    event: "onCastEnd",
    msg: JSON.stringify({
      pkgName: targetPkg,
      leftWindow: activeMirrorProcs.size > 0 ? activeMirrorProcs.size + 1 : 0,
    }),
  });
}

function launchMirrorWindow(pkg, title) {
  const appRoot = process.env.OPLUS_APP_ROOT || path.resolve(__dirname, "..");
  const uiBin =
    [
      path.join(appRoot, "bin", "oplus-connect-ui"),
      path.join(appRoot, "target", "release", "oplus-connect-ui"),
      path.join(appRoot, "target", "debug", "oplus-connect-ui"),
    ].find((p) => fs.existsSync(p)) || path.join(appRoot, "bin", "oplus-connect-ui");
  const targetPkg = pkg || "";
  // Close existing window for the same pkg (if any)
  for (const entry of Array.from(activeMirrorProcs)) {
    if (entry.pkg === targetPkg) {
      try { entry.proc.kill("SIGTERM"); } catch (_) {}
      activeMirrorProcs.delete(entry);
    }
  }
  // Allocate smallest unused cid (0, 1, 2...) so the first cast window (full screen OR per-app OR clicked notif)
  // always gets client_id=0 (required by ColorOS com.oplus.cast for the primary session).
  const usedCids = new Set(Array.from(activeMirrorProcs).map((e) => e.cid));
  let cid = 0;
  while (usedCids.has(cid)) cid++;
  const winTitle = title || targetPkg || "Phone Screen";
  if (fs.existsSync(uiBin)) {
    console.log(`[cast-ipc] Launching floating mirror window: ${uiBin} cid=${cid} title=${JSON.stringify(winTitle)} pkg=${targetPkg || "(full screen)"}`);
    const proc = spawn(uiBin, [], {
      env: {
        ...process.env,
        OPLUS_MIRROR_ONLY: "1",
        OPLUS_MIRROR_PKG: targetPkg,
        OPLUS_MIRROR_TITLE: winTitle,
        OPLUS_MIRROR_CID: String(cid),
      },
      stdio: "ignore",
      detached: false,
    });
    const entry = { proc, pkg: targetPkg, cid };
    activeMirrorProcs.add(entry);
    emitCastEvent({
      event: "onCastSuccess",
      msg: JSON.stringify({ component: targetPkg }),
    });
    proc.on("exit", () => {
      activeMirrorProcs.delete(entry);
      emitCastEvent({
        event: "onCastEnd",
        msg: JSON.stringify({
          pkgName: targetPkg,
          // On macOS (`isMac() === true`), background.js treats `leftWindow <= 1` as "all windows closed"
          leftWindow: activeMirrorProcs.size > 0 ? activeMirrorProcs.size + 1 : 0,
        }),
      });
    });
  } else {
    sendDaemonCmd(targetPkg ? `cast --cid ${cid} ${targetPkg}` : `cast --cid ${cid}`);
  }
}

function startCastIpcServer() {
  if (castServerStarted) return;
  castServerStarted = true;
  try {
    if (fs.existsSync(CAST_IPC_SOCK)) fs.unlinkSync(CAST_IPC_SOCK);
  } catch (_) {}

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      const urlObj = new URL(req.url || "/", "http://localhost");
      const pathname = urlObj.pathname;
      const paramsB64 = urlObj.searchParams.get("params") || "";
      let decodedParams = "";
      try {
        if (paramsB64) decodedParams = Buffer.from(paramsB64, "base64").toString("utf8");
      } catch (_) {
        decodedParams = paramsB64;
      }
      console.log(`[cast-ipc] ${req.method} ${pathname}`, decodedParams ? decodedParams.slice(0, 200) : "");

      if (pathname === "/start_mirror") {
        let pkg = "";
        let appTitle = "";
        let audioMode = "pc";
        try {
          const parsed = JSON.parse(decodedParams || body || "{}");
          pkg =
            parsed.componentName ||
            parsed.component_name ||
            parsed.package_name ||
            parsed.packageName ||
            "";
          appTitle =
            parsed.application_name ||
            parsed.applicationName ||
            parsed.app_name ||
            parsed.appName ||
            (!pkg ? (parsed.phone_name || parsed.phoneName || "Phone Screen") : "");
          if (parsed.audio_output_source === 1) audioMode = "phone";
          else if (parsed.audio_output_source === 2) audioMode = "both";
          else if (parsed.audio_output_source === 0) audioMode = "pc";
          else audioMode = null;
          if (parsed.shortcut_key && typeof parsed.shortcut_key === "object") {
            saveShortcuts(parsed.shortcut_key);
          }
          if (parsed.image_quality) {
            sendDaemonCmd(`quality ${parsed.image_quality}`);
          }
          console.log("[cast-ipc] /start_mirror parsed:", JSON.stringify(parsed).slice(0, 320));
        } catch (_) {}
        // Only apply Electron's initial audio_output_source when no cast window is already open;
        // additional per-app / main cast windows inherit the currently active speaker choice.
        if (activeMirrorProcs.size === 0 && audioMode) {
          sendDaemonCmd(`audio ${audioMode}`);
        }
        launchMirrorWindow(pkg, appTitle);
      } else if (pathname === "/stop_mirror" || pathname === "/stop_all_cast") {
        let pkg = "";
        try {
          const parsed = JSON.parse(decodedParams || body || "{}");
          pkg = parsed.component_name || parsed.componentName || "";
        } catch (_) {}
        stopMirrorWindow(pkg, pathname === "/stop_all_cast");
      } else if (pathname === "/change_image_quality") {
        let q = "auto";
        try {
          const parsed = JSON.parse(decodedParams || body || "{}");
          if (parsed.image_quality) q = String(parsed.image_quality);
        } catch (_) {}
        console.log(`[cast-ipc] /change_image_quality -> ${q}`);
        sendDaemonCmd(`quality ${q}`);
        emitCastEvent({
          event: "onImageQualityChanged",
          msg: JSON.stringify({ image_quality: q }),
        });
      } else if (pathname === "/change_set_short_cut_key") {
        try {
          const parsed = JSON.parse(decodedParams || body || "{}");
          saveShortcuts(parsed.shortcut_key || parsed);
        } catch (_) {}
      } else if (pathname === "/change_theme") {
        console.log("[cast-ipc] /change_theme:", decodedParams || body);
      } else if (pathname === "/start_gamecast_setting") {
        console.log("[cast-ipc] /start_gamecast_setting -> Game Keymap toggle is in the cast window top bar");
        spawn("notify-send", ["O+ Connect", "Use the gamepad icon in the cast window top bar for WASD + Space/J/K/L keymap"], {
          stdio: "ignore",
          detached: true,
        }).unref();
      } else if (pathname === "/change_audio_output") {
        let mode = "pc";
        let code = 0;
        try {
          const parsed = JSON.parse(decodedParams || body || "{}");
          const v = parsed.audio_output_source ?? parsed.audio_output ?? 0;
          code = Number(v);
          if (code === 1) mode = "phone";
          else if (code === 2) mode = "both";
          else mode = "pc";
        } catch (_) {}
        console.log(`[cast-ipc] /change_audio_output -> mode=${mode} (code=${code})`);
        sendDaemonCmd(`audio ${mode}`);
        emitCastEvent({
          event: "onAudioOutputChanged",
          msg: JSON.stringify({ audio_output: code }),
        });
      }

      const json = JSON.stringify({ status: 0, data: "ok" });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(json),
      });
      res.end(json);
    });
  });

  server.listen(CAST_IPC_SOCK, () => {
    console.log("[cast-ipc] Linux Cast HTTP-over-UDS server listening on", CAST_IPC_SOCK);
  });
  server.on("error", (err) => {
    console.error("[cast-ipc] server error:", err);
  });
}

// Cross-Device Screen Share HTTP-over-UDS server (`/tmp/oplus-ex-ipc`, 7 macOS endpoints)
const EX_IPC_SOCK = "/tmp/oplus-ex-ipc";
let exScreenShareState = { active: false, location: "right", hdr: false };

function startExIpcServer() {
  try {
    if (fs.existsSync(EX_IPC_SOCK)) fs.unlinkSync(EX_IPC_SOCK);
  } catch (_) {}

  const server = http.createServer((req, res) => {
    const parsedUrl = new URL(req.url, "http://localhost");
    const pathname = parsedUrl.pathname;
    const rawParams = parsedUrl.searchParams.get("params") || "";
    let decodedParams = "";
    try {
      decodedParams = rawParams ? Buffer.from(rawParams, "base64").toString("utf8") : "";
    } catch (_) {
      decodedParams = rawParams;
    }

    let body = "";
    req.on("data", (c) => (body += c.toString("utf8")));
    req.on("end", () => {
      console.log(`[ex-ipc] ${req.method} ${pathname} ${(decodedParams || body).slice(0, 160)}`);
      let resp = { status: 0, data: "ok" };
      if (pathname === "/ping") {
        resp = { status: 0, data: "pong" };
      } else if (pathname === "/start_screen_sharing") {
        exScreenShareState.active = true;
        sendDaemonCmd(`dbus_pub Oplus_MacConnect ${JSON.stringify({ key: "screenShare", value: JSON.stringify({ state: 1, location: exScreenShareState.location }) })}`);
        resp = { status: 0, data: JSON.stringify({ active: true }) };
      } else if (pathname === "/stop_screen_sharing") {
        exScreenShareState.active = false;
        sendDaemonCmd(`dbus_pub Oplus_MacConnect ${JSON.stringify({ key: "screen_share_cancel", value: "{}" })}`);
        resp = { status: 0, data: JSON.stringify({ active: false }) };
      } else if (pathname === "/change_screen_location") {
        try {
          const p = JSON.parse(decodedParams || body || "{}");
          if (p.location) exScreenShareState.location = String(p.location);
        } catch (_) {}
        sendDaemonCmd(`dbus_pub Oplus_MacConnect ${JSON.stringify({ key: "screen_share_auto_location", value: JSON.stringify({ location: exScreenShareState.location }) })}`);
        resp = { status: 0, data: JSON.stringify({ location: exScreenShareState.location }) };
      } else if (pathname === "/get_hdr_state") {
        resp = { status: 0, data: JSON.stringify({ hdr: exScreenShareState.hdr }) };
      } else if (pathname === "/change_hdr_state") {
        try {
          const p = JSON.parse(decodedParams || body || "{}");
          exScreenShareState.hdr = Boolean(p.hdr ?? p.enable);
        } catch (_) {}
        resp = { status: 0, data: JSON.stringify({ hdr: exScreenShareState.hdr }) };
      } else if (pathname === "/sync_cast_state") {
        resp = { status: 0, data: JSON.stringify(exScreenShareState) };
      }
      const json = JSON.stringify(resp);
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(json),
      });
      res.end(json);
    });
  });

  server.listen(EX_IPC_SOCK, () => {
    console.log("[ex-ipc] Linux Screen Share HTTP-over-UDS server listening on", EX_IPC_SOCK);
  });
  server.on("error", (err) => {
    console.error("[ex-ipc] server error:", err);
  });
}

// Local WebDAV Phone Storage Bridge (`http://127.0.0.1:46899/`, Linux equivalent of macOS FileProvider)
const WEBDAV_PORT = 46899;
let webdavServer = null;

function startPhoneWebDavServer() {
  if (webdavServer) return;
  const rootDir = path.join(os.homedir(), "Downloads", "O+Connect");
  try { fs.mkdirSync(rootDir, { recursive: true }); } catch (_) {}

  const escXml = (s) =>
    String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  webdavServer = http.createServer((req, res) => {
    try {
      const urlPath = decodeURIComponent(new URL(req.url, "http://127.0.0.1").pathname);
      const rel = path.normalize(urlPath).replace(/^(\.\.[/\\])+/, "").replace(/^\/+/, "");
      const fullPath = path.join(rootDir, rel);
      if (!fullPath.startsWith(rootDir)) {
        res.writeHead(403);
        return res.end("Forbidden");
      }

      if (req.method === "OPTIONS") {
        res.writeHead(200, {
          DAV: "1, 2",
          Allow: "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND",
        });
        return res.end();
      }
      if (req.method === "PROPFIND") {
        if (!fs.existsSync(fullPath)) {
          res.writeHead(404);
          return res.end();
        }
        const st = fs.statSync(fullPath);
        const depth = req.headers.depth === "0" ? 0 : 1;
        const items = [{ href: encodeURI("/" + rel), st, isDir: st.isDirectory() }];
        if (st.isDirectory() && depth > 0) {
          for (const name of fs.readdirSync(fullPath)) {
            const p = path.join(fullPath, name);
            try {
              const cst = fs.statSync(p);
              const subRel = rel ? `${rel}/${name}` : name;
              items.push({ href: encodeURI("/" + subRel), st: cst, isDir: cst.isDirectory() });
            } catch (_) {}
          }
        }
        const xml =
          `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">` +
          items
            .map(
              (it) =>
                `<D:response><D:href>${escXml(it.href)}${it.isDir && !it.href.endsWith("/") ? "/" : ""}</D:href>` +
                `<D:propstat><D:prop>` +
                `<D:resourcetype>${it.isDir ? "<D:collection/>" : ""}</D:resourcetype>` +
                `<D:getcontentlength>${it.isDir ? 0 : it.st.size}</D:getcontentlength>` +
                `<D:getlastmodified>${it.st.mtime.toUTCString()}</D:getlastmodified>` +
                `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
            )
            .join("") +
          `</D:multistatus>`;
        res.writeHead(207, { "Content-Type": "application/xml; charset=utf-8" });
        return res.end(xml);
      }
      if (req.method === "GET" || req.method === "HEAD") {
        if (!fs.existsSync(fullPath)) {
          res.writeHead(404);
          return res.end();
        }
        const st = fs.statSync(fullPath);
        if (st.isDirectory()) {
          const listing = fs.readdirSync(fullPath).join("\n");
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
          return res.end(req.method === "HEAD" ? "" : listing);
        }
        res.writeHead(200, { "Content-Length": st.size });
        if (req.method === "HEAD") return res.end();
        return fs.createReadStream(fullPath).pipe(res);
      }
      if (req.method === "PUT") {
        fs.mkdirSync(path.dirname(fullPath), { recursive: true });
        const ws = fs.createWriteStream(fullPath);
        req.pipe(ws);
        ws.on("finish", () => {
          sendDaemonCmd(`put "${fullPath.replace(/"/g, '\\"')}"`);
          res.writeHead(201);
          res.end();
        });
        ws.on("error", () => {
          res.writeHead(500);
          res.end();
        });
        return;
      }
      if (req.method === "MKCOL") {
        fs.mkdirSync(fullPath, { recursive: true });
        res.writeHead(201);
        return res.end();
      }
      if (req.method === "DELETE") {
        if (fs.existsSync(fullPath)) fs.rmSync(fullPath, { recursive: true, force: true });
        res.writeHead(204);
        return res.end();
      }
      res.writeHead(405);
      res.end();
    } catch (_) {
      res.writeHead(500);
      res.end();
    }
  });
  webdavServer.listen(WEBDAV_PORT, "127.0.0.1", () => {
    console.log(`[webdav] Linux FileProvider WebDAV mount ready at dav://127.0.0.1:${WEBDAV_PORT}/ (root=${rootDir})`);
  });
  webdavServer.on("error", (err) => {
    console.warn("[webdav] server error:", err.message);
  });
}

// Start DSP, Cast, Screen Share, and WebDAV servers immediately when shim is loaded
startDspIpcServer();
startCastIpcServer();
startExIpcServer();
startPhoneWebDavServer();

const activeOshareTasks = new Map();
const registerOshareTimer = (taskId, timer, stateCb) => {
  activeOshareTasks.set(String(taskId), { timer, stateCb });
};
const unregisterOshareTimer = (taskId) => {
  activeOshareTasks.delete(String(taskId));
};

const baseBridge = {
  initLog(logPath) {
    console.log("[neon-shim] initLog:", logPath);
    return 0;
  },

  subscribe(eventName, cb) {
    console.log("[neon-shim] subscribe:", eventName);
    if (!listeners.has(eventName)) listeners.set(eventName, []);
    listeners.get(eventName).push(cb);

    if (eventName === "bind_service") {
      setTimeout(() => {
        emitEvent("bind_service", { status: "service_connected" });
      }, 300);
      setTimeout(() => {
        emitEvent("bind_service", { status: "transport_enable" });
      }, 600);
    }

    if (eventName === "connect_callback" && fs.existsSync(CTRL_SOCK) && isDaemonLiveConnected()) {
      setTimeout(() => {
        if (isDaemonLiveConnected()) {
          emitUiConnected("initial_live");
        }
      }, 900);
    }

    if (eventName === "databus_callback") {
      setTimeout(() => {
        emitEvent("databus_callback", { event: "databus_callback_enable" });
      }, 500);
    }

    if (eventName === "onPeerDeviceInfoChanged" && lastBatteryInfo) {
      setTimeout(() => {
        emitEvent("onPeerDeviceInfoChanged", {
          device_id: "04810748FDFF",
          batteryInfo: lastBatteryInfo,
        });
      }, 200);
    }

    if (eventName === "usb_state_callback" && activeUsbSerial) {
      setTimeout(() => {
        emitUsbState(activeUsbSerial, "LogicConnected");
      }, 300);
    }

    if (eventName === "onAgentFound" && discoveredAgents.size > 0) {
      setTimeout(() => {
        replayDiscoveredAgents();
      }, 150);
    }
    return 0;
  },

  unsubscribe(eventName) {
    listeners.delete(eventName);
    return 0;
  },

  checkLocalNetwork() {
    for (const cb of networkPermCbs) {
      try { cb("true"); } catch (_) {}
    }
    return true;
  },

  wifiInformation() {
    return JSON.stringify({
      ip: getLocalLanIp(),
      ssid: "KATELYN16_5G",
      connected: true,
    });
  },

  getLocalDeviceName() {
    return os.hostname() || "Miyabi";
  },

  registerNetworkPermissionCallback(cb) {
    if (typeof cb === "function") {
      networkPermCbs.push(cb);
      setTimeout(() => cb("true"), 50);
    }
    return 0;
  },

  listAudioDevices() {
    return {
      code: 0,
      data: [
        {
          id: "default-linux-pipewire",
          name: "Built-in Audio",
          is_default: true,
          is_builtin: true,
        },
      ],
    };
  },
  monitorAudioHardwareChanges() {
    return { code: 0 };
  },
  createAgent() {
    console.log("[neon-shim] createAgent()");
    return 0;
  },
  find_processes_by_name() {
    return [];
  },
  syncSystemCertificatesForElectronHttps() {
    return true;
  },
  requestNotificationPermission(cb) {
    if (typeof cb === "function") setTimeout(() => cb(true), 20);
    return true;
  },
  subscribeCast(eventName, cb) {
    console.log("[neon-shim] subscribeCast:", eventName);
    if (typeof cb === "function") {
      castListeners.add(cb);
      setTimeout(() => {
        try {
          cb(JSON.stringify({ event: "cast_service_enable" }));
        } catch (e) {
          console.error("[neon-shim] subscribeCast cb error:", e);
        }
      }, 100);
    }
    return 0;
  },
  getAgentState(deviceId) {
    return fs.existsSync(CTRL_SOCK) ? "connected" : "disconnected";
  },
  connectAgent(deviceId, connectType, address) {
    console.log("[neon-shim] connectAgent:", deviceId, connectType, address);
    const devId = String(deviceId || "").trim().toUpperCase();
    const cached = devId ? discoveredAgents.get(devId) : null;
    const rawAddr = String(address || (cached && (cached.connect_address || cached.ip)) || "").trim();
    if (rawAddr && !isDaemonLiveConnected()) {
      const parts = rawAddr.split(":");
      const targetIp = parts[0];
      const targetPort = Number(parts[1]) || (cached && cached.port) || 10152;
      if (targetIp) {
        sendDaemonCmd(`connect ${targetIp} ${targetPort}`);
      }
    }
    for (const cb of agentConnectCbs) {
      setTimeout(() => {
        try {
          cb(deviceId || "04810748FDFF");
        } catch (_) {}
      }, 50);
    }
    return "connected";
  },
  registerAgentCallback(onConnect, onDisconnect, onMsg) {
    if (typeof onConnect === "function") {
      agentConnectCbs.push(onConnect);
      if (fs.existsSync(CTRL_SOCK)) {
        setTimeout(() => {
          try {
            onConnect("04810748FDFF");
          } catch (_) {}
        }, 400);
      }
    }
    if (typeof onDisconnect === "function") agentDisconnectCbs.push(onDisconnect);
    if (typeof onMsg === "function") agentMsgCbs.push(onMsg);
    return 0;
  },
  sendMsg(a, b) {
    const raw = b !== undefined ? b : a;
    const str = (typeof raw === "string" ? raw : JSON.stringify(raw)).replace(/\n/g, "");
    console.log("[neon-shim] sendMsg -> oplus-connectd:", str.slice(0, 160));
    if (oshareClient && !oshareClient.destroyed) {
      oshareClient.write(str + "\n");
    } else {
      osharePendingQueue.push(str);
      connectOshareBridge();
    }
    return 0;
  },
  fileManagerAddDragListening() {
    return 0;
  },
  getDesktopWallpaper() {
    return "";
  },
  listenForTrayMoved() {
    return 0;
  },
  initclipboard() {
    return 0;
  },

  oshareInitSocket() {
    return 0;
  },
  oshareConfig() {
    return 0;
  },
  oshareSetDebugLog() {
    return 0;
  },
  oshareRegisterReceive() {
    return 0;
  },
  copyLocalFilesToClipboard(pathsArg) {
    try {
      let raw = pathsArg;
      if (typeof raw === "string") {
        try { raw = JSON.parse(raw); } catch (_) { raw = [raw]; }
      }
      const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
      const paths = list
        .map((x) => {
          if (typeof x === "string") return x;
          if (x && typeof x === "object") return x.filePathCache || x.localPath || x.filePath || x.path || "";
          return "";
        })
        .filter((p) => p && fs.existsSync(p));
      if (paths.length === 0) {
        console.warn("[neon-shim] copyLocalFilesToClipboard: no existing paths in", String(pathsArg).slice(0, 160));
        return 0;
      }
      console.log("[neon-shim] copyLocalFilesToClipboard -> wl-copy:", paths);
      const ext = path.extname(paths[0]).toLowerCase();
      const isImg = paths.length === 1 && [".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"].includes(ext);
      if (isImg && ext === ".png") {
        const data = fs.readFileSync(paths[0]);
        const cp = spawn("wl-copy", ["--type", "image/png"], { stdio: ["pipe", "ignore", "ignore"] });
        cp.stdin.end(data);
      } else if (isImg) {
        // Convert JPEG/WebP/etc. to PNG on the fly so all Linux apps accept Ctrl+V image paste
        const conv = spawn("ffmpeg", ["-v", "error", "-i", paths[0], "-f", "image2pipe", "-vcodec", "png", "-"], {
          stdio: ["ignore", "pipe", "ignore"],
        });
        const cp = spawn("wl-copy", ["--type", "image/png"], { stdio: ["pipe", "ignore", "ignore"] });
        conv.stdout.pipe(cp.stdin);
        conv.on("error", () => {
          // Fallback: copy raw file URI list if ffmpeg is absent
          const uris = paths.map((p) => "file://" + encodeURI(p)).join("\r\n") + "\r\n";
          const c2 = spawn("wl-copy", ["--type", "text/uri-list"], { stdio: ["pipe", "ignore", "ignore"] });
          c2.stdin.end(uris);
        });
      } else {
        const uris = paths.map((p) => "file://" + encodeURI(p)).join("\r\n") + "\r\n";
        const cp = spawn("wl-copy", ["--type", "text/uri-list"], { stdio: ["pipe", "ignore", "ignore"] });
        cp.stdin.end(uris);
      }
    } catch (e) {
      console.error("[neon-shim] copyLocalFilesToClipboard error:", e);
    }
    return 0;
  },

  copyFilesToClipboard(pathsArg) {
    return baseBridge.copyLocalFilesToClipboard(pathsArg);
  },

  oshareGetThumbnail(remotePath, savePath, cb) {
    try {
      const target = savePath || path.join(os.tmpdir(), `oplus-thumb-${Date.now()}.jpg`);
      const name = path.basename(String(remotePath || ""));
      const cached = path.join(os.homedir(), "Downloads", "O+Connect", name);
      if (name && fs.existsSync(cached)) {
        if (target !== cached) {
          try { fs.copyFileSync(cached, target); } catch (_) {}
        }
        if (typeof cb === "function") cb(0, target);
        return target;
      }
      if (remotePath) {
        sendDaemonCmd(`get "${String(remotePath).replace(/"/g, '\\"')}"`);
      }
      if (typeof cb === "function") cb(0, target);
      return target;
    } catch (_) {
      return "";
    }
  },

  oshareGetThumbnailBuffer(remotePath, cb) {
    try {
      const name = path.basename(String(remotePath || ""));
      const cached = path.join(os.homedir(), "Downloads", "O+Connect", name);
      if (name && fs.existsSync(cached)) {
        const buf = fs.readFileSync(cached);
        if (typeof cb === "function") cb(0, buf);
        return buf;
      }
    } catch (_) {}
    if (typeof cb === "function") cb(0, Buffer.alloc(0));
    return Buffer.alloc(0);
  },

  oshareCancelTask(taskId) {
    console.log("[neon-shim] oshareCancelTask:", taskId);
    const entry = activeOshareTasks.get(String(taskId));
    if (entry) {
      clearInterval(entry.timer);
      activeOshareTasks.delete(String(taskId));
      if (typeof entry.stateCb === "function") {
        try { entry.stateCb(taskId, "TASK_CANCELLED", "Cancelled by user", ""); } catch (_) {}
      }
    }
    return 0;
  },

  oshareCancelFileTask(taskId, _fileId) {
    return baseBridge.oshareCancelTask(taskId);
  },

  oshareStopTaskWithType(taskType) {
    console.log("[neon-shim] oshareStopTaskWithType:", taskType);
    for (const [tid, entry] of activeOshareTasks.entries()) {
      clearInterval(entry.timer);
      if (typeof entry.stateCb === "function") {
        try { entry.stateCb(tid, "TASK_CANCELLED", "Cancelled by user", ""); } catch (_) {}
      }
      activeOshareTasks.delete(tid);
    }
    return 0;
  },

  oshareUpload(taskId, transferParamsStr, progressCb, stateCb, deviceId) {
    console.log("[neon-shim] oshareUpload:", taskId, deviceId, String(transferParamsStr).slice(0, 200));
    let items = [];
    try {
      if (typeof transferParamsStr === "string") {
        if (transferParamsStr.trim().startsWith("[")) {
          items = JSON.parse(transferParamsStr);
        } else {
          items = transferParamsStr
            .split(";")
            .filter(Boolean)
            .map((u, idx) => ({ fileId: `${taskId}_${idx}`, url: u }));
        }
      } else if (Array.isArray(transferParamsStr)) {
        items = transferParamsStr;
      } else if (transferParamsStr && typeof transferParamsStr === "object") {
        items = [transferParamsStr];
      }
    } catch (e) {
      console.error("[neon-shim] oshareUpload parse error:", e);
      if (typeof stateCb === "function") stateCb(taskId, "TASK_FAILED", String(e), "");
      return -1;
    }

    const expandPath = (p, out) => {
      try {
        const st = fs.statSync(p);
        if (st.isDirectory()) {
          for (const entry of fs.readdirSync(p)) {
            if (entry.startsWith(".")) continue;
            expandPath(path.join(p, entry), out);
          }
        } else if (st.isFile()) {
          out.push({ localPath: p, size: st.size });
        }
      } catch (_) {}
    };

    const normalized = [];
    for (let i = 0; i < items.length; i++) {
      const it = items[i] || {};
      let rawPath = it.url || it.path || "";
      if (rawPath.startsWith("file://")) {
        try {
          rawPath = decodeURIComponent(rawPath.replace(/^file:\/\//, ""));
        } catch (_) {
          rawPath = rawPath.replace(/^file:\/\//, "");
        }
      }
      if (rawPath.startsWith("~/")) {
        rawPath = path.join(os.homedir(), rawPath.slice(2));
      }
      if (!rawPath || !fs.existsSync(rawPath)) {
        console.warn("[neon-shim] oshareUpload missing local file:", rawPath);
        continue;
      }
      const filesFound = [];
      expandPath(rawPath, filesFound);
      for (let j = 0; j < filesFound.length; j++) {
        const f = filesFound[j];
        normalized.push({
          fileId: filesFound.length === 1 ? (it.fileId || `${taskId}_${i}`) : `${it.fileId || taskId}_${i}_${j}`,
          localPath: f.localPath,
          name: path.basename(f.localPath),
          size: f.size,
          pct: 10,
          done: false,
        });
      }
    }

    if (normalized.length === 0) {
      if (typeof stateCb === "function") stateCb(taskId, "TASK_FAILED", "No valid local files to upload", "");
      return -1;
    }

    // Record current daemon log size before queuing `put` so we only match fresh upload completions
    const logPath = "/tmp/oplus-connectd.log";
    let logOffset = 0;
    try {
      if (fs.existsSync(logPath)) logOffset = fs.statSync(logPath).size;
    } catch (_) {}

    const quoted = normalized.map((n) => `"${n.localPath.replace(/"/g, '\\"')}"`).join(" ");
    sendDaemonCmd(`put ${quoted}`);

    for (const item of normalized) {
      if (typeof progressCb === "function") {
        progressCb(taskId, 10, item.fileId, item.size);
      }
    }

    const startTime = Date.now();
    const timer = setInterval(() => {
      let tail = "";
      try {
        if (fs.existsSync(logPath)) {
          const st = fs.statSync(logPath);
          if (st.size > logOffset) {
            const fd = fs.openSync(logPath, "r");
            const len = Math.min(st.size - logOffset, 256 * 1024);
            const buf = Buffer.alloc(len);
            fs.readSync(fd, buf, 0, len, logOffset);
            fs.closeSync(fd);
            tail = buf.toString("utf8");
          }
        }
      } catch (_) {}

      if (tail.includes("`put` failed:")) {
        clearInterval(timer);
        if (typeof stateCb === "function") {
          stateCb(taskId, "TASK_FAILED", "Upload failed on daemon", "");
        }
        return;
      }

      for (const item of normalized) {
        if (item.done) continue;
        const doneMarker1 = `UPLOAD STREAMED RAW! *** "${item.name}"`;
        const doneMarker2 = `UPLOAD STREAMED ZIP! *** "${item.name}"`;
        if (tail.includes(doneMarker1) || tail.includes(doneMarker2)) {
          item.done = true;
          item.pct = 100;
          if (typeof progressCb === "function") {
            progressCb(taskId, 100, item.fileId, item.size);
          }
          if (typeof stateCb === "function") {
            stateCb(taskId, "SUCCESS", "", item.fileId);
          }
        } else {
          item.pct = Math.min(92, item.pct + 8);
          if (typeof progressCb === "function") {
            progressCb(taskId, item.pct, item.fileId, item.size);
          }
        }
      }

      if (normalized.every((i) => i.done)) {
        clearInterval(timer);
        if (typeof stateCb === "function") {
          stateCb(taskId, "TASK_SUCCESS", "", "");
        }
      } else if (Date.now() - startTime > 300000) {
        clearInterval(timer);
        if (typeof stateCb === "function") {
          stateCb(taskId, "TASK_FAILED", "Upload timeout", "");
        }
      }
    }, 250);

    return 0;
  },
  oshareDownload(taskId, transferParamsStr, progressCb, stateCb, downloadPath, deviceId) {
    console.log("[neon-shim] oshareDownload:", taskId, downloadPath, deviceId);
    let items = [];
    try {
      items = typeof transferParamsStr === "string" ? JSON.parse(transferParamsStr) : transferParamsStr;
      if (!Array.isArray(items)) items = [items];
    } catch (e) {
      console.error("[neon-shim] oshareDownload parse error:", e);
      if (typeof stateCb === "function") stateCb(taskId, "TASK_FAILED", String(e), "");
      return -1;
    }

    const daemonDlDir = path.join(os.homedir(), "Downloads", "O+Connect");
    fs.mkdirSync(daemonDlDir, { recursive: true });
    if (downloadPath) fs.mkdirSync(downloadPath, { recursive: true });

    const remotePaths = items.map((it) => `"${it.url || it.path}"`).join(" ");
    sendDaemonCmd(`get ${remotePaths}`);

    // Poll downloaded files in ~/Downloads/O+Connect and drive Electron's progress/state callbacks
    const pending = items.map((it) => ({
      fileId: it.fileId || taskId,
      name: it.name || path.basename(it.url || it.path || "file"),
      size: Number(it.size) || 0,
      targetPath: it.targetPath || path.join(downloadPath || daemonDlDir, it.name || path.basename(it.url || "")),
      done: false,
      lastSize: -1,
      stableTicks: 0,
    }));

    const startTime = Date.now();
    const timer = setInterval(() => {
      let allDone = true;
      for (const item of pending) {
        if (item.done) continue;
        allDone = false;
        const srcPath = path.join(daemonDlDir, item.name);
        try {
          if (fs.existsSync(srcPath)) {
            const st = fs.statSync(srcPath);
            const cur = st.size;
            const pct = item.size > 0 ? Math.min(99, Math.floor((cur * 100) / item.size)) : 50;
            if (typeof progressCb === "function") {
              progressCb(taskId, pct, item.fileId, item.size || cur);
            }
            if ((item.size > 0 && cur >= item.size) || (cur > 0 && cur === item.lastSize && item.stableTicks >= 3)) {
              // Copy to targetPath if different from ~/Downloads/O+Connect/<name>
              if (path.resolve(srcPath) !== path.resolve(item.targetPath)) {
                try {
                  fs.mkdirSync(path.dirname(item.targetPath), { recursive: true });
                  fs.copyFileSync(srcPath, item.targetPath);
                } catch (_) {}
              }
              item.done = true;
              if (typeof progressCb === "function") {
                progressCb(taskId, 100, item.fileId, item.size || cur);
              }
              if (typeof stateCb === "function") {
                stateCb(taskId, "SUCCESS", "", item.targetPath);
              }
            } else if (cur === item.lastSize) {
              item.stableTicks++;
            } else {
              item.lastSize = cur;
              item.stableTicks = 0;
            }
          }
        } catch (_) {}
      }

      if (pending.every((i) => i.done)) {
        clearInterval(timer);
        unregisterOshareTimer(taskId);
        if (typeof stateCb === "function") {
          stateCb(taskId, "TASK_SUCCESS", "", downloadPath || daemonDlDir);
        }
      } else if (Date.now() - startTime > 120000) {
        clearInterval(timer);
        unregisterOshareTimer(taskId);
        if (typeof stateCb === "function") {
          stateCb(taskId, "TASK_FAILED", "Download timeout", "");
        }
      }
    }, 200);
    registerOshareTimer(taskId, timer, stateCb);

    return 0;
  },

  createNotification(jsonStr, cb) {
    try {
      const data = typeof jsonStr === "string" ? JSON.parse(jsonStr) : jsonStr || {};
      const key = data.key || data.Key || `notif_${Date.now()}`;
      // Do NOT spawn a duplicate Electron desktop notification — `oplus-connectd` already displays
      // the rich Linux D-Bus notification (with real app icon, "Mark as read", and "Open on Phone").
      // Keep `cb` registered here so clicking "Open on Phone" on that rich notification triggers cast!
      activeNotifs.set(key, { notif: null, cb, data });
    } catch (e) {
      console.error("[neon-shim] createNotification error:", e);
    }
    return 0;
  },
  removeSingleNotification(key) {
    const entry = activeNotifs.get(key);
    activeNotifs.delete(key);
    if (entry && entry.notif) {
      try { entry.notif.close(); } catch (_) {}
    }
    return 0;
  },
  clearAllNotification() {
    for (const [, entry] of activeNotifs) {
      if (entry && entry.notif) {
        try { entry.notif.close(); } catch (_) {}
      }
    }
    activeNotifs.clear();
    return 0;
  },
  hasUnreadNotification() {
    return Promise.resolve(activeNotifs.size > 0 ? "true" : "false");
  },
  play_mp3(filePath) {
    try {
      if (!filePath || typeof filePath !== "string") return 0;
      const p = filePath.replace(/^file:\/\//, "");
      if (!fs.existsSync(p)) return 0;
      console.log("[neon-shim] play_mp3 ->", p);
      const cmd = `pw-play "$1" 2>/dev/null || paplay "$1" 2>/dev/null || ffplay -nodisp -autoexit -loglevel quiet "$1" 2>/dev/null || mpv --no-video --really-quiet "$1" 2>/dev/null || true`;
      execFile("sh", ["-c", cmd, "--", p], { timeout: 10000 }, () => {});
    } catch (_) {}
    return 0;
  },
  openNotificationCenter() {
    return new Promise((resolve) => {
      try {
        const localInir = path.join(os.homedir(), ".local", "bin", "inir");
        const inirBin = fs.existsSync(localInir) ? localInir : "inir";
        const desktop = (process.env.XDG_CURRENT_DESKTOP || "").toUpperCase();
        let inirTarget = "sidebarRight";
        try {
          const cfgPath = path.join(os.homedir(), ".config", "illogical-impulse", "config.json");
          if (fs.existsSync(cfgPath)) {
            const raw = fs.readFileSync(cfgPath, "utf8");
            const m = raw.match(/"panelFamily"\s*:\s*"([^"]+)"/);
            if (m && m[1] === "waffle") inirTarget = "wnotificationCenter";
          }
        } catch (_) {}
        console.log(`[neon-shim] openNotificationCenter() desktop=${desktop || "unknown"}`);
        const cmd = [
          `if [ -n "$NIRI_SOCKET" ] && (command -v "${inirBin}" >/dev/null 2>&1 || [ -x "${inirBin}" ]); then`,
          `  "${inirBin}" ${inirTarget} open`,
          `elif command -v swaync-client >/dev/null 2>&1; then`,
          `  swaync-client -op`,
          `elif command -v dunstctl >/dev/null 2>&1; then`,
          `  dunstctl history-pop`,
          `elif echo "${desktop}" | grep -q GNOME; then`,
          `  gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell --method org.gnome.Shell.Eval "Main.panel.statusArea.dateMenu.menu.toggle()" >/dev/null 2>&1 || true`,
          `elif echo "${desktop}" | grep -q KDE; then`,
          `  (qdbus6 org.kde.kglobalaccel /component/plasmashell invokeShortcut "manage activities" >/dev/null 2>&1 || qdbus org.kde.plasmashell /PlasmaShell org.kde.PlasmaShell.toggleDashboard >/dev/null 2>&1 || true)`,
          `fi`,
        ].join("\n");
        execFile("sh", ["-c", cmd], { timeout: 3000 }, () => {
          resolve("true");
        });
      } catch (e) {
        console.error("[neon-shim] openNotificationCenter error:", e);
        resolve("false");
      }
    });
  },
  notificationRegisterCallback() {
    return 0;
  },
  notificationShowToast() {
    return 0;
  },
  fileProviderAddDomain() {
    startPhoneWebDavServer();
    return 0;
  },
  fileProviderCheckExtensionAuthorization() {
    return 1;
  },

  DragFileFromMobile(payloadArg) {
    try {
      const obj = typeof payloadArg === "string" ? JSON.parse(payloadArg) : payloadArg || {};
      const paths = [];
      if (Array.isArray(obj)) {
        for (const it of obj) {
          if (typeof it === "string") paths.push(it);
          else if (it && (it.filePath || it.path)) paths.push(it.filePath || it.path);
        }
      } else if (obj.filePath || obj.path) {
        paths.push(obj.filePath || obj.path);
      }
      if (paths.length > 0) {
        const quoted = paths.map((p) => `"${String(p).replace(/"/g, '\\"')}"`).join(" ");
        sendDaemonCmd(`get ${quoted}`);
        console.log("[neon-shim] DragFileFromMobile -> queued OShare get:", paths);
        spawn("notify-send", ["O+ Connect", `Pulling ${paths.length} dragged file(s) from phone...`], {
          stdio: "ignore",
          detached: true,
        }).unref();
      }
    } catch (e) {
      console.warn("[neon-shim] DragFileFromMobile error:", e.message);
    }
    return 0;
  },
  dragPeerToLocal(payloadArg) {
    return baseBridge.DragFileFromMobile(payloadArg);
  },

  searchFilesByName(queryArg) {
    try {
      const q = String(
        typeof queryArg === "string" ? queryArg : (queryArg && (queryArg.keyword || queryArg.name)) || ""
      )
        .trim()
        .toLowerCase();
      const base = path.join(os.homedir(), "Downloads", "O+Connect");
      if (!q || !fs.existsSync(base)) return "[]";
      const hits = [];
      for (const name of fs.readdirSync(base)) {
        if (name.toLowerCase().includes(q)) {
          const full = path.join(base, name);
          try {
            const st = fs.statSync(full);
            hits.push({ fileName: name, filePath: full, fileSize: st.size, dataModified: st.mtimeMs });
          } catch (_) {}
        }
      }
      return JSON.stringify(hits);
    } catch (_) {
      return "[]";
    }
  },
  searchRemoteFiles(queryArg) {
    return baseBridge.searchFilesByName(queryArg);
  },
  searchRemoteFolders() {
    return "[]";
  },
  searchRemoteRecentFiles() {
    try {
      const base = path.join(os.homedir(), "Downloads", "O+Connect");
      if (!fs.existsSync(base)) return "[]";
      const items = fs
        .readdirSync(base)
        .map((name) => {
          const full = path.join(base, name);
          try {
            const st = fs.statSync(full);
            return { fileName: name, filePath: full, fileSize: st.size, dataModified: st.mtimeMs };
          } catch (_) {
            return null;
          }
        })
        .filter(Boolean)
        .sort((a, b) => b.dataModified - a.dataModified)
        .slice(0, 20);
      return JSON.stringify(items);
    } catch (_) {
      return "[]";
    }
  },

  notificationDeleteToast(key) {
    if (!key) {
      for (const [, entry] of activeNotifs) {
        if (entry && entry.notif) {
          try { entry.notif.close(); } catch (_) {}
        }
      }
      activeNotifs.clear();
    } else {
      const entry = activeNotifs.get(key);
      activeNotifs.delete(key);
      if (entry && entry.notif) {
        try { entry.notif.close(); } catch (_) {}
      }
    }
    return 0;
  },
};

// Safe Proxy: logs any unimplemented neon-bridge call and returns a benign default instead of crashing
const proxyBridge = new Proxy(baseBridge, {
  get(target, prop) {
    if (prop in target) return target[prop];
    if (typeof prop === "symbol" || prop === "__esModule" || prop === "then") {
      return undefined;
    }
    return (...args) => {
      console.log(`[neon-shim] stub call: ${String(prop)}(${args.length} args)`);
      return 0;
    };
  },
});

module.exports = proxyBridge;
