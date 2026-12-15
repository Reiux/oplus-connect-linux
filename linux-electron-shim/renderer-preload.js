// Preload injected into all O+ Connect renderer processes so `isMac()` and `getDspUrl()`
// resolve to macOS Unix sockets (`/tmp/oplus-dsp-ipc`, `/tmp/oplus-cast-ipc`) and macOS UI layout.
try {
  Object.defineProperty(process, "platform", {
    value: "darwin",
    configurable: true,
    writable: true,
  });
} catch (_) {}

// Replace missing macOS fonts (`-apple-system`, `SF Pro`, `PingFang SC`) so Chromium
// never falls back to serif / Times New Roman on Linux.
const injectLinuxFonts = () => {
  try {
    if (document.getElementById("oplus-linux-font-fix")) return;
    const style = document.createElement("style");
    style.id = "oplus-linux-font-fix";
    style.textContent = `
      @font-face {
        font-family: "PingFang SC";
        src: local("Adwaita Sans"), local("Noto Sans CJK SC"), local("Noto Sans"), local("Cantarell"), local("DejaVu Sans");
      }
      @font-face {
        font-family: "SF Pro Text";
        src: local("Adwaita Sans"), local("Noto Sans"), local("Cantarell"), local("DejaVu Sans");
      }
      @font-face {
        font-family: "SF Pro Display";
        src: local("Adwaita Sans"), local("Noto Sans"), local("Cantarell"), local("DejaVu Sans");
      }
      @font-face {
        font-family: "OPPOSans";
        src: local("Adwaita Sans"), local("Noto Sans"), local("Cantarell"), local("DejaVu Sans");
      }
      @font-face {
        font-family: "OPPO Sans";
        src: local("Adwaita Sans"), local("Noto Sans"), local("Cantarell"), local("DejaVu Sans");
      }
      html, body, div, span, p, a, h1, h2, h3, h4, h5, h6, label, li, button, input, select, textarea {
        font-family: "Adwaita Sans", "Noto Sans", "Noto Sans CJK SC", "Cantarell", "DejaVu Sans", system-ui, sans-serif !important;
        -webkit-font-smoothing: antialiased;
      }
      .remote-control-settings {
        display: none !important;
      }
    `;
    (document.head || document.documentElement).appendChild(style);
  } catch (_) {}
};

// Hide the macOS-only Sunlogin Remote Control sidebar item & Settings menu entry cleanly
const hideRemoteControlEntries = () => {
  try {
    if (!document.body) return;
    const candidates = document.querySelectorAll("li, a, button, div, span");
    for (const el of candidates) {
      if (el.children.length > 0) continue;
      const rawTxt = (el.textContent || "").trim();
      if (rawTxt === "CS_STOP_CAST") {
        el.textContent = "Stop casting";
        continue;
      }
      const txt = rawTxt.toLowerCase();
      if (txt === "remote control" || txt === "远程控制") {
        // Only climb to an enclosing item container that exclusively wraps "Remote control"
        // (never hide a shared parent row that also contains "Screencast" or other buttons!)
        let target = el;
        let p = el.parentElement;
        while (p && p !== document.body) {
          const pTxt = (p.textContent || "").trim().toLowerCase();
          const rect = p.getBoundingClientRect();
          if (pTxt === txt && rect.height > 0 && rect.height <= 76 && rect.width <= 320) {
            target = p;
            p = p.parentElement;
          } else {
            break;
          }
        }
        if (target.style.display !== "none") {
          target.style.display = "none";
        }
      }
    }
  } catch (_) {}
};

if (typeof window !== "undefined") {
  window.addEventListener("DOMContentLoaded", () => {
    injectLinuxFonts();
    hideRemoteControlEntries();
    try {
      let timer = null;
      const obs = new MutationObserver(() => {
        if (timer) return;
        timer = setTimeout(() => {
          timer = null;
          hideRemoteControlEntries();
        }, 120);
      });
      obs.observe(document.documentElement, { childList: true, subtree: true });
    } catch (_) {}
  });
  setTimeout(() => {
    injectLinuxFonts();
    hideRemoteControlEntries();
  }, 80);

  const openDeviceNameModal = () => {
    try {
      if (document.getElementById("oplus-linux-rename-modal")) return;
      const fs = require("fs");
      const os = require("os");
      const path = require("path");
      const cfgPath = path.join(os.homedir(), ".config", "oplus-connect-linux-electron", "config.json");
      let currentName = os.hostname() || "Miyabi";
      try {
        if (fs.existsSync(cfgPath)) {
          const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
          currentName =
            (cfg.localDeviceInfo && cfg.localDeviceInfo.deviceName) ||
            (cfg.devicePublicData && cfg.devicePublicData.deviceName) ||
            currentName;
        }
      } catch (_) {}

      const backdrop = document.createElement("div");
      backdrop.id = "oplus-linux-rename-modal";
      backdrop.style.cssText =
        "position:fixed;inset:0;z-index:999999;background:rgba(0,0,0,0.55);display:flex;align-items:center;justify-content:center;";
      const card = document.createElement("div");
      card.style.cssText =
        "width:340px;background:#252528;color:#f2f2f7;border:1px solid rgba(255,255,255,0.12);border-radius:16px;padding:20px;box-shadow:0 16px 40px rgba(0,0,0,0.5);font-family:inherit;";
      card.innerHTML = `
        <div style="font-size:16px;font-weight:600;margin-bottom:12px;">Device name</div>
        <input id="oplus-rename-input" type="text" maxlength="40" style="width:100%;box-sizing:border-box;padding:10px 12px;border-radius:10px;border:1px solid rgba(255,255,255,0.18);background:#1b1b1e;color:#fff;font-size:14px;outline:none;margin-bottom:16px;" />
        <div style="display:flex;justify-content:flex-end;gap:10px;">
          <button id="oplus-rename-cancel" style="padding:8px 16px;border-radius:18px;border:none;background:rgba(255,255,255,0.1);color:#fff;cursor:pointer;font-size:13px;">Cancel</button>
          <button id="oplus-rename-save" style="padding:8px 18px;border-radius:18px;border:none;background:#0a84ff;color:#fff;cursor:pointer;font-size:13px;font-weight:600;">Save</button>
        </div>
      `;
      backdrop.appendChild(card);
      document.body.appendChild(backdrop);
      const input = card.querySelector("#oplus-rename-input");
      input.value = currentName;
      input.focus();
      input.select();

      const close = () => backdrop.remove();
      backdrop.addEventListener("click", (ev) => {
        if (ev.target === backdrop) close();
      });
      card.querySelector("#oplus-rename-cancel").addEventListener("click", close);
      const save = () => {
        const next = (input.value || "").trim();
        if (!next) return;
        try {
          let cfg = {};
          if (fs.existsSync(cfgPath)) cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
          cfg.localDeviceInfo = { ...(cfg.localDeviceInfo || {}), deviceName: next };
          cfg.devicePublicData = { ...(cfg.devicePublicData || {}), deviceName: next };
          fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, "\t"), "utf8");
          const qrPath = "/tmp/oplus-connectd-qr.json";
          if (fs.existsSync(qrPath)) {
            const qr = JSON.parse(fs.readFileSync(qrPath, "utf8"));
            if (qr && qr.lan_connect) {
              qr.lan_connect.name = next;
              fs.writeFileSync(qrPath, JSON.stringify(qr), "utf8");
            }
          }
          const { spawn } = require("child_process");
          spawn("notify-send", ["O+ Connect", `Device name updated to "${next}"`], {
            stdio: "ignore",
            detached: true,
          }).unref();
        } catch (err) {
          console.error("[renderer-preload] Failed saving device name:", err);
        }
        close();
      };
      card.querySelector("#oplus-rename-save").addEventListener("click", save);
      input.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") save();
        if (ev.key === "Escape") close();
      });
    } catch (_) {}
  };

  document.addEventListener(
    "click",
    (e) => {
      try {
        let el = e.target;
        for (let i = 0; i < 4 && el && el !== document.body; i++) {
          const txt = (el.textContent || "").trim();
          const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
          if (
            rect &&
            rect.height > 24 &&
            rect.height <= 80 &&
            rect.width > 180 &&
            (txt === "Device name" || txt.startsWith("Device name") || txt === "设备名称")
          ) {
            e.preventDefault();
            e.stopPropagation();
            openDeviceNameModal();
            return;
          }
          el = el.parentElement;
        }
      } catch (_) {}
    },
    true
  );

  const sendPathsToPhone = (paths) => {
    if (!paths || paths.length === 0) return;
    try {
      const { ipcRenderer } = require("electron");
      if (ipcRenderer && typeof ipcRenderer.invoke === "function") {
        ipcRenderer.invoke("oplus-linux-send-paths", paths).catch((err) => {
          console.error("[renderer-preload] ipc oplus-linux-send-paths error:", err);
        });
        return;
      }
    } catch (err) {
      console.error("[renderer-preload] ipcRenderer unavailable, trying direct socket:", err);
    }
    try {
      const net = require("net");
      const quoted = paths.map((p) => `"${p.replace(/"/g, '\\"')}"`).join(" ");
      const sock = net.createConnection("/tmp/oplus-connectd.sock", () => {
        sock.write(`put ${quoted}\n`);
        sock.end();
      });
      sock.on("error", (err) => {
        console.error("[renderer-preload] oplus-connectd.sock error:", err);
      });
    } catch (err) {
      console.error("[renderer-preload] Linux upload error:", err);
    }
  };

  // Native Linux Drag-and-Drop (always preventDefault on dragover so Wayland/XWayland accepts drops!)
  // On `miniwindow`, let O+ Connect's own native macOS drop UI render instead of covering it with a custom overlay.
  const isMiniWindow = () =>
    Boolean(window.location && String(window.location.href).includes("miniwindow"));
  let dragDepth = 0;
  const ensureDropOverlay = () => {
    if (isMiniWindow()) return null;
    let el = document.getElementById("oplus-linux-drop-overlay");
    if (!el && document.body) {
      el = document.createElement("div");
      el.id = "oplus-linux-drop-overlay";
      el.style.cssText =
        "position:fixed;inset:12px;z-index:2147483647;display:none;align-items:center;justify-content:center;" +
        "border:2px dashed #4c8dff;border-radius:16px;background:rgba(20,24,36,0.78);color:#fff;" +
        "font-size:18px;font-weight:600;pointer-events:none;backdrop-filter:blur(6px);";
      el.textContent = "Drop files to send to phone (OPPO Connect)";
      document.body.appendChild(el);
    }
    return el;
  };

  window.addEventListener(
    "dragenter",
    (e) => {
      e.preventDefault();
      dragDepth++;
      const el = ensureDropOverlay();
      if (el) el.style.display = "flex";
    },
    true
  );

  window.addEventListener(
    "dragover",
    (e) => {
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    },
    true
  );

  window.addEventListener(
    "dragleave",
    () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        const el = document.getElementById("oplus-linux-drop-overlay");
        if (el) el.style.display = "none";
      }
    },
    true
  );

  window.addEventListener(
    "drop",
    (e) => {
      dragDepth = 0;
      const el = document.getElementById("oplus-linux-drop-overlay");
      if (el) el.style.display = "none";
      if (!e.dataTransfer) return;

      const paths = [];
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        for (const f of Array.from(e.dataTransfer.files)) {
          if (f && f.path) paths.push(f.path);
        }
      }
      if (paths.length === 0) {
        const uriList =
          e.dataTransfer.getData("text/uri-list") ||
          e.dataTransfer.getData("text/plain") ||
          "";
        for (const line of uriList.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed.startsWith("file://")) {
            try {
              paths.push(decodeURIComponent(trimmed.replace(/^file:\/\//, "")));
            } catch (_) {
              paths.push(trimmed.replace(/^file:\/\//, ""));
            }
          }
        }
      }
      if (paths.length === 0) return;

      e.preventDefault();
      e.stopPropagation();
      if (isMiniWindow()) {
        try {
          const target = e.target || document.body || window;
          target.dispatchEvent(new Event("dragleave", { bubbles: true }));
        } catch (_) {}
      }
      sendPathsToPhone(paths);
    },
    true
  );
}
