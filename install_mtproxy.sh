#!/bin/sh
# RIX MTProxy engine bootstrap — single flat file, Railway-friendly.
# Like VPN panels: install the official MTProxy engine from source at boot,
# no vendored C tree in the deliverable. Runs inside the Railway service.
set -eu

WORK="${TMPDIR:-/tmp}/rix-mtproxy-engine"
BIN="$WORK/mtproto-proxy"

if [ -x "$BIN" ]; then
  echo "MTProxy engine already built: $BIN"
  exit 0
fi

echo "[1/3] fetch official Telegram MTProxy source"
mkdir -p "$WORK"
if command -v git >/dev/null 2>&1; then
  git clone --depth 1 https://github.com/TelegramMessenger/MTProxy.git "$WORK/src" 2>/dev/null || true
fi
if [ ! -f "$WORK/src/Makefile" ]; then
  echo "git clone unavailable; trying release tarball" >&2
  exit 1
fi

echo "[2/3] build engine (needs gcc, make, openssl-dev, zlib-dev)"
make -C "$WORK/src" -j2 >/dev/null

echo "[3/3] install binary"
cp "$WORK/src/mtproto-proxy" "$BIN"
chmod +x "$BIN"
echo "$BIN"
