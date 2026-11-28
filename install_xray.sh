#!/bin/sh
# Install pinned Xray-core and Caddy binaries at build time.
# No secrets are stored here: UUID and WS path come from Railway variables.
set -eu

BIN_DIR="${RIX_BIN_DIR:-/opt/rix/bin}"
XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
CADDY_VERSION="${CADDY_VERSION:-v2.11.4}"

say()  { printf '%s\n' "$*"; }
fail() { printf 'install_xray.sh: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || fail "curl is required"
mkdir -p "$BIN_DIR"

if [ -x "$BIN_DIR/xray" ] && [ -x "$BIN_DIR/caddy" ]; then
  say "xray and caddy already installed at $BIN_DIR"
  exit 0
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) XRAY_ASSET="Xray-linux-64.zip"; CADDY_ASSET="caddy_${CADDY_VERSION#v}_linux_amd64.tar.gz" ;;
  aarch64|arm64) XRAY_ASSET="Xray-linux-arm64-v8a.zip"; CADDY_ASSET="caddy_${CADDY_VERSION#v}_linux_arm64.tar.gz" ;;
  *) fail "unsupported architecture: $ARCH" ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ ! -x "$BIN_DIR/xray" ]; then
  URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}"
  say "downloading pinned Xray-core $XRAY_VERSION"
  curl -fsSL --max-time 120 -o "$TMP/xray.zip" "$URL" || fail "xray download failed"
  # Release digest file contains SHA2-256 checksums; verify when available.
  if curl -fsSL --max-time 30 -o "$TMP/xray.dgst" "${URL}.dgst" 2>/dev/null; then
    expected="$(grep 'SHA2-256' "$TMP/xray.dgst" | awk '{print $NF}' | head -1)"
    actual="$(sha256sum "$TMP/xray.zip" | awk '{print $1}')"
    if [ -n "$expected" ] && [ "$expected" != "$actual" ]; then
      fail "xray checksum mismatch"
    fi
  else
    say "WARNING: xray digest unavailable; archive not checksum-verified"
  fi
  command -v unzip >/dev/null 2>&1 || fail "unzip is required"
  unzip -oq "$TMP/xray.zip" -d "$TMP/xray" || fail "xray unzip failed"
  install -m 755 "$TMP/xray/xray" "$BIN_DIR/xray"
fi

if [ ! -x "$BIN_DIR/caddy" ]; then
  URL="https://github.com/caddyserver/caddy/releases/download/${CADDY_VERSION}/${CADDY_ASSET}"
  say "downloading pinned Caddy $CADDY_VERSION"
  curl -fsSL --max-time 120 -o "$TMP/caddy.tar.gz" "$URL" || fail "caddy download failed"
  tar -xzf "$TMP/caddy.tar.gz" -C "$TMP" caddy || fail "caddy extract failed"
  install -m 755 "$TMP/caddy" "$BIN_DIR/caddy"
fi

"$BIN_DIR/xray" version || fail "xray binary is not runnable"
"$BIN_DIR/caddy" version || fail "caddy binary is not runnable"
say "installed xray and caddy at $BIN_DIR"
