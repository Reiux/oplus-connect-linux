#!/usr/bin/env bash
set -euo pipefail
ROOT="/home/rei/Downloads/oplus-connect-linux"
cd "$ROOT/linux-electron-shim"
exec ./node_modules/electron/dist/electron --no-sandbox --ozone-platform-hint=auto . "$@"
