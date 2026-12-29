#!/usr/bin/env sh
# MutForge installer (Linux x86_64 / arm64, macOS arm64)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ulinkcode/mutforge/main/scripts/install.sh | sh
#   sh install.sh --prefix /usr/local --version v0.7.0
#   sh install.sh --uninstall --prefix ~/.local
set -eu

REPO="ulinkcode/mutforge"
PREFIX="${HOME}/.local"
VERSION="latest"
UNINSTALL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      [ "$#" -ge 2 ] || { echo "Error: --prefix requires a directory argument" >&2; exit 2; }
      PREFIX="$2"; shift 2 ;;
    --version)
      [ "$#" -ge 2 ] || { echo "Error: --version requires a tag argument" >&2; exit 2; }
      VERSION="$2"; shift 2 ;;
    --uninstall)
      UNINSTALL=1; shift ;;
    -h|--help)
      echo "Usage: install.sh [--prefix <dir>] [--version <tag|latest>] [--uninstall]"
      exit 0 ;;
    *)
      echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$UNINSTALL" -eq 1 ]; then
  rm -f "${PREFIX}/bin/mutforge"
  rm -f "${PREFIX}/lib/libmutforge_engine.a" "${PREFIX}/lib/libmutforge_core.a" "${PREFIX}/lib/libmutforge_fuzzer_rt.a"
  rm -f "${PREFIX}/lib/libmutforge_afl.so" "${PREFIX}/lib/libmutforge_afl.dylib"
  rm -rf "${PREFIX}/include/mutforge" "${PREFIX}/share/mutforge" "${PREFIX}/lib/cmake/mutforge"
  echo "Uninstalled MutForge from ${PREFIX}"
  exit 0
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${OS}-${ARCH}" in
  linux-x86_64|linux-amd64) PLATFORM="linux-x86_64" ;;
  linux-aarch64|linux-arm64) PLATFORM="linux-arm64" ;;
  darwin-arm64|darwin-aarch64) PLATFORM="macos-arm64" ;;
  *)
    echo "Unsupported platform: ${OS}-${ARCH}. Build from source with CMake." >&2
    exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  # Resolve via HTTP 302 redirect (avoids unauthenticated api.github.com 60/hr rate limit).
  LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  TAG="${LATEST_URL##*/}"
  if [ -z "$TAG" ] || [ "$TAG" = "latest" ]; then
    echo "Failed to resolve latest release tag from GitHub." >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

ARCHIVE="mutforge-${TAG}-${PLATFORM}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading MutForge ${TAG} for ${PLATFORM}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum (fail-closed)..."
EXPECTED="$(awk -v f="${ARCHIVE}" '($2 == f || $2 == "*"f) { print $1; exit }' "${TMPDIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Error: SHA-256 entry for ${ARCHIVE} not found in SHA256SUMS.txt. Aborting." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Error: neither sha256sum nor shasum is installed; cannot verify archive integrity. Aborting." >&2
  exit 1
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "Error: SHA-256 mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

tar -C "$TMPDIR" -xzf "${TMPDIR}/${ARCHIVE}"
SRC="${TMPDIR}/mutforge-${TAG}-${PLATFORM}"
mkdir -p "${PREFIX}/bin" "${PREFIX}/lib" "${PREFIX}/include" "${PREFIX}/share"
cp -R "${SRC}/bin/"* "${PREFIX}/bin/"
cp -R "${SRC}/lib/"* "${PREFIX}/lib/"
cp -R "${SRC}/include/"* "${PREFIX}/include/"
cp -R "${SRC}/share/"* "${PREFIX}/share/"
chmod +x "${PREFIX}/bin/mutforge"

echo "Installed MutForge ${TAG} to ${PREFIX}"
case ":${PATH}:" in
  *":${PREFIX}/bin:"*) ;;
  *) echo "Add to PATH: export PATH=\"${PREFIX}/bin:\$PATH\"" ;;
esac
echo "Quick check: mutforge setup doctor"
