//! Linux Electron launcher for the official macOS `O+Connect.app` frontend (`app_unpacked/background.js`).
//! Intercepts native macOS `.node` addons and redirects `neon-bridge/index.node` to our clean-room Linux shim.

const Module = require("module");
const path = require("path");
const fs = require("fs");
const os = require("os");

// Enforce single-instance BEFORE loading neon-bridge-shim so a second launch (e.g. clicking the app icon)
// never unlinks /tmp/oplus-dsp-ipc, /tmp/oplus-cast-ipc, or spawns a duplicate oplus-connectd.
const electron = require("electron");
if (electron && electron.app && !electron.app.requestSingleInstanceLock()) {
  electron.app.exit(0);
}

const APP_ROOT = process.env.OPLUS_APP_ROOT || path.resolve(__dirname, "..");
const resolveFirstExisting = (candidates) => candidates.find((p) => fs.existsSync(p)) || candidates[0];
const MACOS_RESOURCES = resolveFirstExisting([
  path.join(APP_ROOT, "resources"),
  path.join(APP_ROOT, "artifacts", "macos", "resources"),
  path.join(APP_ROOT, "artifacts", "macos", "O+Connect.app", "Contents", "Resources"),
]);
const MACOS_APP_DIR = resolveFirstExisting([
  path.join(APP_ROOT, "app_unpacked"),
  path.join(APP_ROOT, "artifacts", "macos", "app_unpacked"),
]);
const NEON_SHIM = require("./neon-bridge-shim");

// Ensure O+Connect config dir exists (let background.js generate its own logConfig.json!)
try {
  const cfgDir = path.join(os.homedir(), ".config", "O+Connect");
  fs.mkdirSync(cfgDir, { recursive: true });
} catch (_) {}

// Point Electron's resourcesPath at the macOS bundle's Resources so assets/pages resolve 1:1
try {
  Object.defineProperty(process, "resourcesPath", {
    value: MACOS_RESOURCES,
    configurable: true,
    writable: true,
  });
} catch (_) {}

// Spoof process.platform = 'darwin' so background.js's isMac() paths, IPC sockets, and UI layout match macOS 1:1
try {
  Object.defineProperty(process, "platform", {
    value: "darwin",
    configurable: true,
    writable: true,
  });
} catch (_) {}

// Guard Electron macOS-only APIs (app.dock, systemPreferences, BrowserWindow macOS options)
if (electron && electron.app) {
  let dropZoneProc = null;
  const UI_BIN_PATH = resolveFirstExisting([
    path.join(APP_ROOT, "bin", "oplus-connect-ui"),
    path.join(APP_ROOT, "target", "release", "oplus-connect-ui"),
    path.join(APP_ROOT, "target", "debug", "oplus-connect-ui"),
  ]);
  const startDropZone = () => {
    try {
      if (dropZoneProc && !dropZoneProc.killed) return;
      if (!fs.existsSync(UI_BIN_PATH)) return;
      console.log("[launcher] Launching native GTK4 floating drop zone");
      dropZoneProc = origSpawn(UI_BIN_PATH, [], {
        cwd: APP_ROOT,
        env: { ...process.env, OPLUS_DROP_ZONE: "1" },
        stdio: "ignore",
        detached: false,
      });
      dropZoneProc.on("exit", () => {
        dropZoneProc = null;
      });
    } catch (e) {
      console.error("[launcher] Failed to launch drop zone:", e);
    }
  };
  const stopDropZone = () => {
    try {
      if (dropZoneProc && !dropZoneProc.killed) {
        dropZoneProc.kill("SIGTERM");
        dropZoneProc = null;
      }
    } catch (_) {}
  };
  electron.app.on("will-quit", stopDropZone);

  // Auto-switch OPPO Account login iframe/webview from timed-out QR scan straight to Email sign-in
  electron.app.on("web-contents-created", (_, contents) => {
    try {
      const { webFrameMain } = electron;
      contents.on("did-frame-finish-load", (_ev, _isMain, framePid, frameRid) => {
        try {
          const frame = webFrameMain && webFrameMain.fromId(framePid, frameRid);
          const url = frame && frame.url ? String(frame.url) : "";
          if (!/(?:oppo|heytap|oneplus)\.com/i.test(url)) return;
          frame
            .executeJavaScript(
              `(() => {
                if (window.__oplusAutoEmailDone) return;
                const tryClick = () => {
                  const els = Array.from(document.querySelectorAll('a, button, div, span, li, p'));
                  const emailEl = els.find((el) => {
                    const t = (el.textContent || '').trim();
                    return (t === 'Email' || t === '邮箱') && el.offsetParent !== null;
                  });
                  if (emailEl) {
                    window.__oplusAutoEmailDone = true;
                    (emailEl.closest('button, a, div[role="button"], li') || emailEl).click();
                    return true;
                  }
                  return false;
                };
                if (!tryClick()) {
                  let n = 0;
                  const iv = setInterval(() => {
                    if (tryClick() || ++n > 24) clearInterval(iv);
                  }, 250);
                }
              })();`,
              true
            )
            .catch(() => {});
        } catch (_) {}
      });
    } catch (_) {}
  });

  electron.app.on("browser-window-created", (_, win) => {
    let isTrayWin = false;
    let isFloatingBallWin = false;

    // Make the tray popover (`miniwindow`) sticky on blur so users can drag-and-drop files
    // from another window without the popover auto-hiding; tray icon click or Esc still closes it.
    const origOn = win.on.bind(win);
    const origAddListener = win.addListener.bind(win);
    const wrapBlur = (origFn) => (event, listener) => {
      if (event === "blur" && typeof listener === "function") {
        return origFn(event, (...args) => {
          if (isTrayWin) return;
          return listener(...args);
        });
      }
      return origFn(event, listener);
    };
    win.on = wrapBlur(origOn);
    win.addListener = wrapBlur(origAddListener);
    const moveTrayInTilingCompositor = () => {
      try {
        const { execFile } = require("child_process");
        const display = electron.screen.getPrimaryDisplay();
        const wa = display ? display.workArea : { x: 0, y: 0, width: 1920, height: 1080 };
        const b = win.getBounds ? win.getBounds() : { width: 328, height: 440 };
        const targetX = 12;
        const targetY = Math.max(12, (wa.height || 1080) - (b.height || 440) - 16);
        if (process.env.NIRI_SOCKET) {
          execFile("niri", ["msg", "-j", "windows"], { timeout: 1500 }, (err, stdout) => {
            if (err || !stdout) return;
            try {
              const wins = JSON.parse(stdout);
              const trayWin = wins.find((w) => {
                if (!w || w.app_id !== "oplus-connect-linux-electron") return false;
                if (w.title === "O+ Connect Tray") return true;
                const ww = w.layout && Array.isArray(w.layout.window_size) ? w.layout.window_size[0] : 0;
                return Boolean(w.is_floating && ww > 0 && ww <= 360);
              });
              if (trayWin && trayWin.id != null) {
                const niriH =
                  (trayWin.layout && Array.isArray(trayWin.layout.window_size) && trayWin.layout.window_size[1]) ||
                  b.height ||
                  440;
                const finalY = Math.max(12, (wa.height || 1080) - niriH - 16);
                execFile(
                  "niri",
                  [
                    "msg",
                    "action",
                    "move-floating-window",
                    "--id",
                    String(trayWin.id),
                    "-x",
                    String(targetX),
                    "-y",
                    String(finalY),
                  ],
                  () => {}
                );
              }
            } catch (_) {}
          });
        } else if (process.env.HYPRLAND_INSTANCE_SIGNATURE) {
          execFile(
            "hyprctl",
            ["dispatch", "movewindowpixel", `exact ${targetX} ${targetY},title:^(O\\+ Connect Tray)$`],
            { timeout: 1500 },
            () => {}
          );
        } else if (process.env.SWAYSOCK) {
          execFile(
            "swaymsg",
            [`[title="^O\\+ Connect Tray$"] floating enable, move position ${targetX} ${targetY}`],
            { timeout: 1500 },
            () => {}
          );
        }
      } catch (_) {}
    };

    const anchorTrayBottomLeft = () => {
      try {
        const display = electron.screen.getPrimaryDisplay();
        const wa = display ? display.workArea : { x: 0, y: 0, width: 1920, height: 1080 };
        const b = win.getBounds ? win.getBounds() : { width: 328, height: 480 };
        const x = (wa.x || 0) + 12;
        const y = Math.max(12, (wa.y || 0) + (wa.height || 1080) - (b.height || 480) - 12);
        origSetPos(x, y);
        if (process.env.NIRI_SOCKET || process.env.HYPRLAND_INSTANCE_SIGNATURE || process.env.SWAYSOCK) {
          setTimeout(moveTrayInTilingCompositor, 60);
          setTimeout(moveTrayInTilingCompositor, 180);
        }
      } catch (_) {}
    };
    const origSetPos = win.setPosition.bind(win);
    const origSetBounds = win.setBounds.bind(win);
    const origShow = win.show.bind(win);
    const origHide = win.hide.bind(win);
    let trayShownAt = 0;
    win.show = () => {
      if (isTrayWin && win.isVisible && win.isVisible() && Date.now() - trayShownAt > 400) {
        trayShownAt = 0;
        return origHide();
      }
      if (isTrayWin) trayShownAt = Date.now();
      return origShow();
    };
    win.setPosition = (x, y, animate) => {
      if (isTrayWin) {
        anchorTrayBottomLeft();
        return;
      }
      return origSetPos(x, y, animate);
    };
    win.setBounds = (bounds, animate) => {
      if (isTrayWin && bounds) {
        const display = electron.screen.getPrimaryDisplay();
        const wa = display ? display.workArea : { x: 0, y: 0, width: 1920, height: 1080 };
        const h = bounds.height || 480;
        return origSetBounds(
          {
            ...bounds,
            x: (wa.x || 0) + 12,
            y: Math.max(12, (wa.y || 0) + (wa.height || 1080) - h - 12),
          },
          animate
        );
      }
      return origSetBounds(bounds, animate);
    };

    const tagIfTray = () => {
      try {
        const url = win.webContents ? win.webContents.getURL() : "";
        const b = win.getBounds ? win.getBounds() : null;
        const detected =
          url.includes("miniwindow") ||
          (b && b.width > 0 && b.width <= 420 && b.height > 0 && b.height <= 640);
        if (url.includes("floatingball")) {
          isFloatingBallWin = true;
          try {
            win.setSkipTaskbar(true);
            win.hide();
          } catch (_) {}
          startDropZone();
          return;
        }
        if (detected) {
          isTrayWin = true;
          win.setTitle("O+ Connect Tray");
          try {
            win.setAlwaysOnTop(true, "floating");
          } catch (_) {}
          anchorTrayBottomLeft();
        } else if (win.webContents) {
          // On macOS, O+ Connect relies on native vibrancy for a frosted backdrop.
          // On Linux (where vibrancies render as raw transparency without compositor blur),
          // give the main window a clean opaque macOS-style light/dark surface that tracks
          // O+ Connect's own in-app theme (via DOM attributes/classes and computed text color).
          win.webContents
            .executeJavaScript(
              `(() => {
                if (window.__oplusBackdropObs) return;
                const apply = () => {
                  const root = document.documentElement;
                  const body = document.body;
                  if (!root || !body) return;
                  const attrText = [
                    root.className || "",
                    body.className || "",
                    ...Array.from(root.attributes || []).map((a) => a.name + "=" + a.value),
                    ...Array.from(body.attributes || []).map((a) => a.name + "=" + a.value),
                  ].join(" ").toLowerCase();
                  let isDark = /\\bdark\\b|theme=dark|mode=dark/.test(attrText);
                  if (!isDark) {
                    const cs = getComputedStyle(body).color || "";
                    const m = cs.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
                    if (m) {
                      const lum = 0.299 * +m[1] + 0.587 * +m[2] + 0.114 * +m[3];
                      if (lum > 140) isDark = true;
                    }
                  }
                  const bg = isDark ? "#1c1c1e" : "#f5f5f7";
                  root.style.setProperty("background-color", bg, "important");
                  body.style.setProperty("background-color", bg, "important");
                };
                apply();
                const obs = new MutationObserver(apply);
                obs.observe(document.documentElement, { attributes: true, subtree: false });
                if (document.body) obs.observe(document.body, { attributes: true, subtree: false });
                window.__oplusBackdropObs = obs;
                setInterval(apply, 1000);
              })();`,
              true
            )
            .catch(() => {});
        }
      } catch (_) {}
    };
    try {
      tagIfTray();
      win.on("show", () => {
        tagIfTray();
        if (isFloatingBallWin) {
          try { win.hide(); } catch (_) {}
          startDropZone();
        }
      });
      win.on("hide", () => {
        if (isFloatingBallWin) stopDropZone();
      });
      win.on("closed", () => {
        if (isFloatingBallWin) stopDropZone();
      });
      win.on("ready-to-show", tagIfTray);
      win.on("resize", () => {
        if (isTrayWin) anchorTrayBottomLeft();
      });
      if (win.webContents) {
        win.webContents.on("did-start-navigation", tagIfTray);
        win.webContents.on("did-finish-load", tagIfTray);
        win.webContents.on("before-input-event", (event, input) => {
          if (isTrayWin && input.type === "keyDown" && input.key === "Escape") {
            event.preventDefault();
            try { win.hide(); } catch (_) {}
          }
        });
      }
      win.on("page-title-updated", (e) => {
        if (isTrayWin) {
          e.preventDefault();
          try {
            win.setTitle("O+ Connect Tray");
          } catch (_) {}
        }
      });
    } catch (_) {}
  });
  // IPC handlers for Linux native file picker and drag-and-drop uploads (works in sandboxed miniwindow too!)
  if (electron.ipcMain) {
    electron.ipcMain.on("oplus-linux-hide-tray", (ev) => {
      try {
        const w = electron.BrowserWindow.fromWebContents(ev.sender);
        if (w) w.hide();
      } catch (_) {}
    });

    electron.ipcMain.handle("oplus-linux-pick-upload", async () => {
      const res = await electron.dialog.showOpenDialog({
        title: "Send files to phone (OPPO Connect)",
        properties: ["openFile", "multiSelections"],
      });
      if (res.canceled || !res.filePaths || res.filePaths.length === 0) return [];
      return res.filePaths;
    });

    electron.ipcMain.handle("oplus-linux-send-paths", async (_ev, paths) => {
      if (!Array.isArray(paths) || paths.length === 0) return { ok: false, error: "empty" };
      const net = require("net");
      const logPath = "/tmp/oplus-connectd.log";
      let logOffset = 0;
      try {
        if (fs.existsSync(logPath)) logOffset = fs.statSync(logPath).size;
      } catch (_) {}

      const cleanPaths = paths.filter((p) => typeof p === "string" && p.length > 0);
      if (cleanPaths.length === 0) return { ok: false, error: "empty" };
      console.log("[launcher] Drag-and-drop sendPathsToPhone:", cleanPaths);

      const quoted = cleanPaths.map((p) => `"${p.replace(/"/g, '\\"')}"`).join(" ");
      const sock = net.createConnection("/tmp/oplus-connectd.sock", () => {
        sock.write(`put ${quoted}\n`);
        sock.end();
      });
      sock.on("error", (err) => {
        console.error("[launcher] oplus-connectd.sock error:", err);
      });

      const names = cleanPaths.map((p) => path.basename(p));
      const label = names.length === 1 ? names[0] : `${names.length} files`;
      origSpawn("notify-send", ["O+ Connect", `Sending ${label} to phone...`], {
        stdio: "ignore",
        detached: true,
      }).unref();

      const started = Date.now();
      const timer = setInterval(() => {
        try {
          if (fs.existsSync(logPath)) {
            const st = fs.statSync(logPath);
            if (st.size > logOffset) {
              const fd = fs.openSync(logPath, "r");
              const len = Math.min(st.size - logOffset, 256 * 1024);
              const buf = Buffer.alloc(len);
              fs.readSync(fd, buf, 0, len, logOffset);
              fs.closeSync(fd);
              const tail = buf.toString("utf8");
              if (tail.includes("`put` failed:")) {
                clearInterval(timer);
                origSpawn("notify-send", ["O+ Connect", `Failed to send ${label}`], {
                  stdio: "ignore",
                  detached: true,
                }).unref();
                return;
              }
              if (
                names.every(
                  (n) =>
                    tail.includes(`UPLOAD STREAMED RAW! *** "${n}"`) ||
                    tail.includes(`UPLOAD STREAMED ZIP! *** "${n}"`)
                )
              ) {
                clearInterval(timer);
                origSpawn("notify-send", ["O+ Connect", `Sent ${label} to OPPO Connect folder!`], {
                  stdio: "ignore",
                  detached: true,
                }).unref();
                return;
              }
            }
          }
        } catch (_) {}
        if (Date.now() - started > 120000) clearInterval(timer);
      }, 300);
      return { ok: true, count: cleanPaths.length };
    });
  }
  const MAC_UA =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) O+Connect/17.100.15 Chrome/114.0.5735.289 Electron/26.6.10 Safari/537.36";
  try {
    electron.app.userAgentFallback = MAC_UA;
  } catch (_) {}

  electron.app.on("session-created", (sess) => {
    try {
      if (typeof sess.setUserAgent === "function") {
        sess.setUserAgent(MAC_UA);
      }
      if (sess.webRequest && typeof sess.webRequest.onErrorOccurred === "function") {
        sess.webRequest.onErrorOccurred(
          { urls: ["*://*.oppo.com/*", "*://*.heytap.com/*", "*://*.heytapcs.com/*"] },
          (details) => {
            console.warn(`[login-net] FAILED ${details.method} ${details.url} -> ${details.error}`);
          }
        );
      }
      const existing = sess.getPreloads ? sess.getPreloads() : [];
      const p = path.join(__dirname, "renderer-preload.js");
      if (!existing.includes(p)) {
        sess.setPreloads([p, ...existing]);
      }
    } catch (_) {}
  });
  electron.app.once("ready", () => {
    try {
      const sess = electron.session && electron.session.defaultSession;
      if (sess) {
        const existing = sess.getPreloads ? sess.getPreloads() : [];
        const p = path.join(__dirname, "renderer-preload.js");
        if (!existing.includes(p)) {
          sess.setPreloads([p, ...existing]);
        }
      }
    } catch (_) {}
  });
  if (!electron.app.dock) {
    electron.app.dock = {
      bounce: () => 0,
      cancelBounce: () => {},
      downloadFinished: () => {},
      setBadge: () => {},
      getBadge: () => "",
      hide: () => {},
      show: () => Promise.resolve(),
      isVisible: () => true,
      setMenu: () => {},
      getMenu: () => null,
      setIcon: () => {},
    };
  }
  const AUTOSTART_DIR = path.join(os.homedir(), ".config", "autostart");
  const AUTOSTART_FILE = path.join(AUTOSTART_DIR, "oplus-connect.desktop");
  electron.app.setLoginItemSettings = (settings) => {
    try {
      const enable = !!(settings && settings.openAtLogin);
      if (enable) {
        fs.mkdirSync(AUTOSTART_DIR, { recursive: true });
        const desktopEntry = [
          "[Desktop Entry]",
          "Type=Application",
          "Name=O+ Connect",
          "Comment=OPPO / OnePlus O+ Connect for Linux",
          `Exec=${process.env.OPLUS_EXEC || path.join(os.homedir(), ".local", "bin", "oplus-connect")}`,
          "Icon=oplus-connect",
          "Terminal=false",
          "Categories=Utility;Network;",
          "X-GNOME-Autostart-enabled=true",
          "",
        ].join("\n");
        fs.writeFileSync(AUTOSTART_FILE, desktopEntry, "utf8");
        console.log("[launcher] Enabled Linux autostart ->", AUTOSTART_FILE);
      } else if (fs.existsSync(AUTOSTART_FILE)) {
        fs.unlinkSync(AUTOSTART_FILE);
        console.log("[launcher] Disabled Linux autostart (removed", AUTOSTART_FILE, ")");
      }
    } catch (e) {
      console.error("[launcher] setLoginItemSettings error:", e);
    }
  };
  electron.app.getLoginItemSettings = () => {
    try {
      return { openAtLogin: fs.existsSync(AUTOSTART_FILE) };
    } catch (_) {
      return { openAtLogin: false };
    }
  };
}
if (electron && electron.Menu && electron.Menu.setApplicationMenu) {
  const origSetMenu = electron.Menu.setApplicationMenu.bind(electron.Menu);
  electron.Menu.setApplicationMenu = (menu) => {
    try {
      Object.defineProperty(process, "platform", { value: "linux", configurable: true, writable: true });
      origSetMenu(menu);
    } catch (_) {
    } finally {
      Object.defineProperty(process, "platform", { value: "darwin", configurable: true, writable: true });
    }
  };
}
if (electron && electron.systemPreferences) {
  const sp = electron.systemPreferences;
  sp.getMediaAccessStatus = () => "granted";
  sp.askForMediaAccess = () => Promise.resolve(true);
  sp.isTrustedAccessibilityClient = () => true;
  if (!sp.subscribeNotification) sp.subscribeNotification = () => 0;
  if (!sp.unsubscribeNotification) sp.unsubscribeNotification = () => {};
  if (!sp.getUserDefault) sp.getUserDefault = () => "";
}

// Guard fs.realpathSync('/Applications') used by getIsInApplications()
const origRealpathSync = fs.realpathSync;
fs.realpathSync = function (p, opts) {
  if (p === "/Applications") return "/Applications";
  return origRealpathSync.apply(this, arguments);
};

// Intercept native `.node` requires (macOS Mach-O binaries cannot load on Linux)
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (typeof request === "string") {
    if (request.includes("neon-bridge") || request.endsWith("index.node")) {
      console.log("[launcher] Redirecting neon-bridge/index.node -> Linux shim");
      return NEON_SHIM;
    }
    if (request.endsWith(".node")) {
      console.log("[launcher] Stubbing macOS native addon:", request);
      return new Proxy(
        {},
        {
          get(_, prop) {
            if (typeof prop === "symbol" || prop === "__esModule" || prop === "then") return undefined;
            return () => 0;
          },
        }
      );
    }
  }
  return origLoad.apply(this, arguments);
};

// Prevent crashes from macOS-only child_process.spawn / exec calls (like `O+Connect Service`, `launchctl`, `手机投屏.app`)
const cp = require("child_process");
const origSpawn = cp.spawn;
cp.spawn = function (cmd, args, opts) {
  if (
    typeof cmd === "string" &&
    (cmd.includes("O+Connect Service") ||
      cmd.includes("手机投屏") ||
      cmd.includes("oplus_remote_service") ||
      cmd.endsWith(".app") ||
      cmd === "launchctl" ||
      cmd === "osascript" ||
      cmd === "open")
  ) {
    console.log("[launcher] Intercepted macOS binary spawn:", cmd, args || []);
    if (cmd.includes("手机投屏")) {
      console.log("[launcher] 手机投屏 spawned — delegating to /tmp/oplus-cast-ipc + subscribeCast");
    }
    const EventEmitter = require("events");
    const fake = new EventEmitter();
    fake.pid = 99999;
    fake.stdout = new EventEmitter();
    fake.stderr = new EventEmitter();
    fake.kill = () => true;
    return fake;
  }
  return origSpawn.apply(this, arguments);
};

const origExecSync = cp.execSync;
cp.execSync = function (cmd, opts) {
  if (typeof cmd === "string") {
    if (cmd.includes("IOPlatformSerialNumber")) {
      return Buffer.from('    "IOPlatformSerialNumber" = "C02LINUXOPLUS17"\n');
    }
    if (cmd.includes("sw_vers")) {
      return Buffer.from("14.5\n");
    }
    if (cmd.includes("scutil")) {
      return Buffer.from((os.hostname() || "Miyabi") + "\n");
    }
    if (cmd.includes("launchctl") || cmd.includes("osascript") || cmd.includes("defaults ")) {
      return Buffer.from("");
    }
  }
  return origExecSync.apply(this, arguments);
};

const origExec = cp.exec;
cp.exec = function (cmd, opts, cb) {
  if (typeof opts === "function") {
    cb = opts;
    opts = {};
  }
  if (
    typeof cmd === "string" &&
    (cmd.includes("launchctl") ||
      cmd.includes("osascript") ||
      cmd.includes("sw_vers") ||
      cmd.includes("system_profiler") ||
      cmd.includes("scutil") ||
      cmd.includes("defaults ") ||
      cmd.includes("O+Connect Service") ||
      cmd.includes("ioreg") ||
      cmd.includes("TCC.db") ||
      cmd.includes("sqlite3"))
  ) {
    console.log("[launcher] Intercepted macOS exec:", cmd.slice(0, 120));
    let out = "";
    if (cmd.includes("sw_vers")) out = "14.5\n";
    if (cmd.includes("scutil --get ComputerName")) out = (os.hostname() || "Miyabi") + "\n";
    if (cmd.includes("TCC.db") || cmd.includes("sqlite3")) out = "2\n";
    if (cb) setTimeout(() => cb(null, out, ""), 5);
    const EventEmitter = require("events");
    const fake = new EventEmitter();
    fake.pid = 99998;
    return fake;
  }
  return origExec.apply(this, arguments);
};

// Boot the real macOS O+ Connect Electron main process!
// Auto-start our Rust `oplus-connectd` backend daemon if it isn't already running
const DAEMON_BIN = resolveFirstExisting([
  path.join(APP_ROOT, "bin", "oplus-connectd"),
  path.join(APP_ROOT, "target", "release", "oplus-connectd"),
  path.join(APP_ROOT, "target", "debug", "oplus-connectd"),
]);
let daemonProc = null;
if (fs.existsSync(DAEMON_BIN)) {
  try {
    const logFd = fs.openSync("/tmp/oplus-connectd.log", "a");
    let customName = "";
    try {
      const cfgFile = path.join(os.homedir(), ".config", "oplus-connect-linux-electron", "config.json");
      if (fs.existsSync(cfgFile)) {
        const cfg = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
        customName =
          (cfg.localDeviceInfo && cfg.localDeviceInfo.deviceName) ||
          (cfg.devicePublicData && cfg.devicePublicData.deviceName) ||
          "";
      }
    } catch (_) {}
    const daemonArgs = customName ? ["--name", customName] : [];
    daemonProc = origSpawn(DAEMON_BIN, daemonArgs, {
      cwd: APP_ROOT,
      stdio: ["ignore", logFd, logFd],
      detached: false,
    });
    console.log(`[launcher] Started oplus-connectd (pid=${daemonProc.pid}, name=${customName || "default"}, log=/tmp/oplus-connectd.log)`);
    const cleanupDaemon = () => {
      if (daemonProc && !daemonProc.killed) {
        try {
          daemonProc.kill("SIGTERM");
        } catch (_) {}
      }
    };
    process.on("exit", cleanupDaemon);
    process.on("SIGINT", () => {
      cleanupDaemon();
      process.exit(0);
    });
    process.on("SIGTERM", () => {
      cleanupDaemon();
      process.exit(0);
    });
    if (electron && electron.app) {
      electron.app.on("will-quit", cleanupDaemon);
    }
  } catch (e) {
    console.error("[launcher] Failed to start oplus-connectd:", e);
  }
} else {
  console.warn("[launcher] oplus-connectd binary not found at", DAEMON_BIN);
}

const bgPath = path.join(MACOS_APP_DIR, "background.js");
if (!fs.existsSync(bgPath)) {
  console.error("[launcher] Missing unpacked macOS background.js at:", bgPath);
  process.exit(1);
}
console.log("[launcher] Booting macOS O+ Connect frontend:", bgPath);
require(bgPath);
