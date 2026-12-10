#!/usr/bin/env sh
# One-line static binary installer for hookwall (macOS / Linux)
set -eu

REPO="joey-zhou/hookwall"
INSTALL_DIR="${HOOKWALL_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${HOOKWALL_VERSION:-latest}"

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl" ;;
        *) echo "Unsupported Linux architecture: $arch" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) echo "Unsupported macOS architecture: $arch" >&2; exit 1 ;;
      esac
      ;;
    *)
      echo "Unsupported OS: $os (on Windows, use install.ps1)" >&2
      exit 1
      ;;
  esac
}

TARGET="$(detect_target)"
ARCHIVE="hookwall-${TARGET}.tar.gz"

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[hookwall] Downloading ${ARCHIVE}..."
curl -fsSL --connect-timeout 10 --max-time 60 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"

if curl -fsSL --connect-timeout 10 --max-time 30 "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt" 2>/dev/null; then
  EXPECTED="$(grep " ${ARCHIVE}$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
    else
      ACTUAL=""
    fi
    if [ -n "$ACTUAL" ] && [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "[hookwall] SHA-256 checksum mismatch!" >&2
      exit 1
    fi
  fi
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 755 "${TMP_DIR}/hookwall" "${INSTALL_DIR}/hookwall"

echo "[hookwall] Installed to ${INSTALL_DIR}/hookwall"
"${INSTALL_DIR}/hookwall" version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "[hookwall] Add to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo "[hookwall] Run 'hookwall init' to auto-detect coding agents and attach hooks."
