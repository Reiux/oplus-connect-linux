#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="$HOME/.local/share/oplus-connect"
BIN_LINK="$HOME/.local/bin/oplus-connect"
ICON_DIR="$HOME/.local/share/icons/hicolor/256x256/apps"
APP_DIR="$HOME/.local/share/applications"
LOG_FILE="/tmp/oplus-connect-install.log"
: > "$LOG_FILE"

DMG_PATH=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dmg)
            DMG_PATH="${2:-}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: ./install.sh --dmg /path/to/O+Connect.dmg"
            echo ""
            echo "Extracts OPPO's official macOS O+Connect frontend locally,"
            echo "builds oplus-connectd and oplus-connect-ui, and installs"
            echo "O+ Connect to ~/.local/share/oplus-connect with a desktop shortcut."
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (use --dmg /path/to/O+Connect.dmg)" >&2
            exit 1
            ;;
    esac
done

# Colors (disabled automatically when not a TTY)
if [[ -t 1 ]]; then
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    GREEN=$'\033[32m'
    RED=$'\033[31m'
    CYAN=$'\033[36m'
    RESET=$'\033[0m'
else
    BOLD=""; DIM=""; GREEN=""; RED=""; CYAN=""; RESET=""
fi

run_step() {
    local label="$1"
    shift
    "$@" >>"$LOG_FILE" 2>&1 &
    local pid=$!
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        printf "\r  ${CYAN}%s${RESET} %s" "${frames[$((i % 10))]}" "$label"
        i=$((i + 1))
        sleep 0.1
    done
    if wait "$pid"; then
        printf "\r  ${GREEN}✓${RESET} %s\n" "$label"
    else
        printf "\r  ${RED}✗${RESET} %s\n\n" "$label"
        echo "${RED}Install failed. Last 25 lines of $LOG_FILE:${RESET}" >&2
        tail -n 25 "$LOG_FILE" >&2
        exit 1
    fi
}

echo ""
echo "${BOLD}O+ Connect for Linux — Installer${RESET}"
echo "${DIM}Full log: $LOG_FILE${RESET}"
echo ""

for cmd in cargo node npm npx 7z python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "${RED}Missing required tool: $cmd${RESET}" >&2
        exit 1
    fi
done

if [[ -z "$DMG_PATH" ]]; then
    echo "Please pass the official macOS O+Connect installer DMG:" >&2
    echo "  ./install.sh --dmg ~/Downloads/O+Connect.dmg" >&2
    echo "" >&2
    echo "Download it from https://connect.oppo.com/" >&2
    exit 1
fi

if [[ ! -f "$DMG_PATH" ]]; then
    echo "${RED}DMG file not found: $DMG_PATH${RESET}" >&2
    exit 1
fi

TMP_WORK="$(mktemp -d /tmp/oplus-connect-install.XXXXXX)"
trap 'rm -rf "$TMP_WORK"' EXIT

step_extract_dmg() {
    7z x -y -o"$TMP_WORK/dmg" "$DMG_PATH" \
        "O+Connect.app/Contents/Resources/app.asar" \
        "O+Connect.app/Contents/Resources/config.ini" \
        "O+Connect.app/Contents/Resources/icon.png" \
        "O+Connect.app/Contents/Resources/assets" \
        "O+Connect.app/Contents/Resources/app_process/手机投屏.app/Contents/MacOS/手机投屏" \
        || true
    APP_BUNDLE="$(find "$TMP_WORK/dmg" -maxdepth 3 -type d -name 'O+Connect.app' | head -n 1)"
    [[ -n "$APP_BUNDLE" && -f "$APP_BUNDLE/Contents/Resources/app.asar" ]]
}

step_unpack_frontend() {
    local app_bundle res_dir asar_path cast_bin cast_assets
    app_bundle="$(find "$TMP_WORK/dmg" -maxdepth 3 -type d -name 'O+Connect.app' | head -n 1)"
    res_dir="$app_bundle/Contents/Resources"
    asar_path="$res_dir/app.asar"
    cast_bin="$res_dir/app_process/手机投屏.app/Contents/MacOS/手机投屏"

    rm -rf "$INSTALL_DIR"
    mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/resources" "$HOME/.local/bin" "$ICON_DIR" "$APP_DIR"
    npx --yes @electron/asar extract "$asar_path" "$INSTALL_DIR/app_unpacked"

    for item in config.ini icon.png assets; do
        if [[ -e "$res_dir/$item" ]]; then
            cp -a "$res_dir/$item" "$INSTALL_DIR/resources/"
        fi
    done

    cast_assets="$ROOT/crates/oplus-connect-ui/assets/macos-cast"
    mkdir -p "$cast_assets"
    if [[ -f "$INSTALL_DIR/app_unpacked/pages/loading/Loading.png" ]]; then
        cp -a "$INSTALL_DIR/app_unpacked/pages/loading/Loading.png" "$cast_assets/loading.png"
    fi

    if [[ -f "$cast_bin" ]]; then
        python3 - "$cast_bin" "$cast_assets" <<'PY'
import re, os, sys
bin_path, out_dir = sys.argv[1], sys.argv[2]
data = open(bin_path, "rb").read()
svgs = [m.group(0) for m in re.finditer(rb"<svg[\s\S]{10,8000}?</svg>", data)]
for raw in svgs:
    s = raw.decode("utf-8", "ignore")
    name = None
    if 'width="12"' in s and '#FF5F57' in s:
        name = "close_hover.svg" if '#7C0505' in s else "close.svg"
    elif 'width="12"' in s and '#FEBC2E' in s:
        name = "min_hover.svg" if '#985601' in s else "min.svg"
    elif 'width="12"' in s and '#28C840' in s:
        name = "max_hover.svg" if '#016301' in s else "max.svg"
    elif 'id="back"' in s and 'white' in s:
        name = "back_dark.svg"
    elif 'width="14"' in s and 'rx="2.25"' in s and 'stroke="white"' in s:
        name = "home_dark.svg"
    elif 'id="List"' in s and 'white' in s:
        name = "list_dark.svg"
    elif 'width="16"' in s and 'M15.0604 6.53107' in s and 'white' in s:
        name = "pin_dark.svg"
    elif 'width="16"' in s and 'M9.7998 0' in s and 'white' in s:
        name = "unpin_dark.svg"
    elif 'width="16"' in s and 'M2.26562 9.31055' in s and 'white' in s:
        name = "screenshot_dark.svg"
    elif 'width="109"' in s and 'rx="33.4224"' in s:
        name = "lock.svg"
    elif 'width="61"' in s and '#006AFF' in s:
        name = "drag.svg"
    if name:
        open(os.path.join(out_dir, name), "wb").write(raw)
PY
    fi
}

step_install_electron() {
    cp -a "$ROOT/linux-electron-shim" "$INSTALL_DIR/electron-shim"
    rm -rf "$INSTALL_DIR/electron-shim/node_modules" "$INSTALL_DIR/electron-shim/package-lock.json"
    (cd "$INSTALL_DIR/electron-shim" && npm install --no-audit --no-fund --ignore-scripts=false)
    if [[ ! -x "$INSTALL_DIR/electron-shim/node_modules/electron/dist/electron" ]]; then
        (cd "$INSTALL_DIR/electron-shim/node_modules/electron" && node install.js) || true
    fi
    if [[ ! -x "$INSTALL_DIR/electron-shim/node_modules/electron/dist/electron" ]]; then
        local ezip
        ezip="$(find "$HOME/.cache/electron" -name 'electron-v26.6.10-linux-x64.zip' 2>/dev/null | head -n 1 || true)"
        if [[ -n "$ezip" ]]; then
            7z x -y -o"$INSTALL_DIR/electron-shim/node_modules/electron/dist" "$ezip"
            echo -n "electron" > "$INSTALL_DIR/electron-shim/node_modules/electron/path.txt"
            chmod +x "$INSTALL_DIR/electron-shim/node_modules/electron/dist/electron"
        fi
    fi
    [[ -x "$INSTALL_DIR/electron-shim/node_modules/electron/dist/electron" ]]
}

step_build_rust() {
    (cd "$ROOT" && cargo build --release -p oplus-connectd -p oplus-connect-ui)
    cp -a "$ROOT/target/release/oplus-connectd" "$INSTALL_DIR/bin/oplus-connectd"
    cp -a "$ROOT/target/release/oplus-connect-ui" "$INSTALL_DIR/bin/oplus-connect-ui"
    strip --strip-unneeded "$INSTALL_DIR/bin/oplus-connectd" "$INSTALL_DIR/bin/oplus-connect-ui" 2>/dev/null || true
}

step_install_shortcut() {
    if [[ -f "$INSTALL_DIR/app_unpacked/icon.png" ]]; then
        cp -a "$INSTALL_DIR/app_unpacked/icon.png" "$ICON_DIR/oplus-connect.png"
    fi

    cat > "$BIN_LINK" <<'LAUNCH'
#!/usr/bin/env bash
set -euo pipefail
export OPLUS_APP_ROOT="$HOME/.local/share/oplus-connect"
export OPLUS_EXEC="$HOME/.local/bin/oplus-connect"
cd "$OPLUS_APP_ROOT/electron-shim"
exec ./node_modules/electron/dist/electron --no-sandbox --ozone-platform-hint=auto . "$@"
LAUNCH
    chmod +x "$BIN_LINK"

    cat > "$APP_DIR/oplus-connect.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=O+ Connect
GenericName=Phone Companion
Comment=Connect your OPPO / OnePlus ColorOS device to Linux (Screen Mirror, Files, Clipboard, Notifications)
Exec=$BIN_LINK
Icon=oplus-connect
Terminal=false
Categories=Network;Utility;FileTransfer;
StartupWMClass=oplus-connect-linux-electron
Keywords=oppo;oneplus;coloros;phone;mirror;cast;share;
DESK
    update-desktop-database "$APP_DIR" 2>/dev/null || true
}

run_step "Extracting O+Connect.dmg" step_extract_dmg
run_step "Unpacking frontend & cast UI assets" step_unpack_frontend
run_step "Installing Electron runtime" step_install_electron
run_step "Building native daemon & GTK4 cast UI" step_build_rust
run_step "Installing launcher & desktop shortcut" step_install_shortcut

echo ""
echo "${GREEN}${BOLD}Installation complete!${RESET}"
echo "  Launch from your app menu (${BOLD}O+ Connect${RESET}) or run: ${CYAN}oplus-connect${RESET}"
echo ""
echo "${DIM}Optional (for wired USB TUN mode):${RESET}"
echo "  sudo setcap cap_net_admin+ep $INSTALL_DIR/bin/oplus-connectd"
echo ""
