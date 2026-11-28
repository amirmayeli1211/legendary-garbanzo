#!/bin/sh
# RIX MTProxy engine bootstrap — idempotent and Railway-friendly.
# Guarantees the two things the app needs at boot:
#   1. the official Telegram MTProxy binary at $MTPROXY_BIN
#   2. proxy-secret + proxy-multi.conf from core.telegram.org at $MTPROXY_DATA_DIR
# On Railway the Dockerfile runs this at build time, so a normal start is only
# three file checks: no compiler and no network required.
set -eu

BIN="${MTPROXY_BIN:-/opt/mtproxy/bin/mtproto-proxy}"
SRC="${MTPROXY_SRC:-/opt/mtproxy/src}"
DATA_DIR="${MTPROXY_DATA_DIR:-/app/data/mtproxy}"

say()  { printf '%s\n' "$*"; }
fail() { printf 'install_mtproxy.sh: %s\n' "$*" >&2; exit 1; }

# --- 1. runtime data -------------------------------------------------------
mkdir -p "$DATA_DIR"
fetch_runtime() {
  url="$1"
  dest="$2"
  if [ -s "$dest" ]; then
    say "cached runtime file: $dest"
    return 0
  fi
  tmp="${dest}.tmp.$$"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 20 -o "$tmp" "$url" 2>/dev/null || true
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 20 -O "$tmp" "$url" 2>/dev/null || true
  fi
  if [ -s "$tmp" ]; then
    mv "$tmp" "$dest"
    say "fetched $url -> $dest"
  else
    rm -f "$tmp"
    fail "cannot fetch $url and no cached copy exists at $dest"
  fi
}
fetch_runtime https://core.telegram.org/getProxySecret "$DATA_DIR/proxy-secret"
fetch_runtime https://core.telegram.org/getProxyConfig "$DATA_DIR/proxy-multi.conf"
# mtproto-proxy calls setuid() for -u nobody; make sure the dropped user can read
# both files and traverse the directory (ports 8444/8888 need no root either).
chmod 755 "$DATA_DIR"
chmod 644 "$DATA_DIR/proxy-secret" "$DATA_DIR/proxy-multi.conf"

# --- 2. engine binary ------------------------------------------------------
if [ -x "$BIN" ]; then
  say "MTProxy engine ready: $BIN"
  exit 0
fi

say "[1/3] preparing build environment for $BIN"
command -v make >/dev/null 2>&1 || fail "make is missing (Debian: build-essential)"
command -v cc   >/dev/null 2>&1 || fail "C compiler is missing (Debian: build-essential)"
# Upstream's Makefile includes these directly; fail with a readable hint rather
# than a wall of compiler errors (the original Railway failure).
for header in openssl/evp.h openssl/rand.h zlib.h; do
  printf '#include <%s>\nint main(void){return 0;}\n' "$header" \
    | cc -x c -fsyntax-only - >/dev/null 2>&1 \
    || fail "missing header <$header> (Debian: libssl-dev zlib1g-dev)"
done

if [ ! -f "$SRC/Makefile" ]; then
  command -v git >/dev/null 2>&1 || fail "git is missing and no MTProxy source is at $SRC"
  say "[2/3] clone official Telegram MTProxy source"
  rm -rf "$SRC"
  git clone --depth 1 https://github.com/TelegramMessenger/MTProxy.git "$SRC" \
    || fail "git clone failed"
else
  say "[2/3] reuse MTProxy source at $SRC"
fi

# The upstream Makefile hardcodes -march=core2; drop it on non-x86 builders.
case "$(uname -m)" in
  x86_64|i686|i386) ;;
  *) sed -i 's/-march=core2 //' "$SRC/Makefile" ;;
esac

say "[3/3] build and install engine"
make -C "$SRC" -j2 >/dev/null || fail "make failed"
# The Makefile emits objs/bin/mtproto-proxy, NOT a binary at the repo root.
BUILT="$SRC/objs/bin/mtproto-proxy"
[ -x "$BUILT" ] || fail "expected binary not found at $BUILT"
mkdir -p "$(dirname "$BIN")"
cp "$BUILT" "$BIN"
chmod +x "$BIN"
say "installed $BIN"
