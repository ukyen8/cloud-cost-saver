#!/usr/bin/env bash
# Zero-Rust bootstrapper & runner for Cloud Cost Saver (`cloud-cost-saver` / `ccs`).
# All bootstrap status/error output goes to stderr (`>&2`) so `--format json` stdout stays pure JSON.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." 2>/dev/null && pwd || true)"

# Verifies a candidate binary is actually Cloud Cost Saver (and not an unrelated
# `ccs` CLI on PATH such as Claude Code Switcher `ccs-rs` / `@kaitranntt/ccs`).
is_cloud_cost_saver_bin() {
  local candidate="$1"
  [[ -x "${candidate}" ]] || return 1

  local ver_out help_out
  ver_out="$("${candidate}" --version </dev/null 2>/dev/null || true)"
  if [[ "${ver_out}" == *"cloud-cost-saver"* ]]; then
    return 0
  fi

  help_out="$("${candidate}" --help </dev/null 2>/dev/null || true)"
  if [[ "${help_out}" == *"CloudFormation"* && "${help_out}" == *"cdk.out"* ]]; then
    return 0
  fi

  return 1
}

# 1. Explicit binary override
if [[ -n "${CCS_BIN:-}" ]]; then
  if [[ -x "${CCS_BIN}" ]]; then
    exec "${CCS_BIN}" "$@"
  fi
  echo "Error: CCS_BIN='${CCS_BIN}' is not an executable file." >&2
  exit 1
fi

# 2. Existing PATH or local workspace build (unless disabled for isolated bootstrap tests)
if [[ "${CCS_SKIP_PATH_LOOKUP:-0}" != "1" ]]; then
  if command -v cloud-cost-saver >/dev/null 2>&1; then
    CANDIDATE_PATH="$(command -v cloud-cost-saver)"
    if is_cloud_cost_saver_bin "${CANDIDATE_PATH}"; then
      exec "${CANDIDATE_PATH}" "$@"
    fi
  fi

  if command -v ccs >/dev/null 2>&1; then
    CANDIDATE_CCS="$(command -v ccs)"
    if is_cloud_cost_saver_bin "${CANDIDATE_CCS}"; then
      exec "${CANDIDATE_CCS}" "$@"
    fi
  fi

  if [[ -n "${REPO_ROOT}" && -f "${REPO_ROOT}/Cargo.toml" ]] && grep -Eq 'name = "(cloud-cost-saver|ccs)"' "${REPO_ROOT}/Cargo.toml" 2>/dev/null; then
    for local_bin in \
      "${REPO_ROOT}/target/release/cloud-cost-saver" \
      "${REPO_ROOT}/target/debug/cloud-cost-saver" \
      "${REPO_ROOT}/target/release/ccs" \
      "${REPO_ROOT}/target/debug/ccs"; do
      if is_cloud_cost_saver_bin "${local_bin}"; then
        exec "${local_bin}" "$@"
      fi
    done
  fi
fi

# 3. Resolve platform asset name matching .github/workflows/release.yml
UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"

case "${UNAME_S}" in
  Darwin)
    OS_NAME="darwin"
    BIN_FILENAME="cloud-cost-saver"
    ;;
  Linux)
    OS_NAME="linux"
    BIN_FILENAME="cloud-cost-saver"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    OS_NAME="windows"
    BIN_FILENAME="cloud-cost-saver.exe"
    ;;
  *)
    echo "Error: Unsupported operating system '${UNAME_S}'. Install Rust and build from source: cargo install --git https://github.com/ukyen8/cloud-cost-saver" >&2
    exit 1
    ;;
esac

case "${UNAME_M}" in
  x86_64|amd64)
    ARCH_NAME="amd64"
    ;;
  arm64|aarch64)
    ARCH_NAME="arm64"
    ;;
  *)
    echo "Error: Unsupported CPU architecture '${UNAME_M}'. Install Rust and build from source." >&2
    exit 1
    ;;
esac

if [[ "${OS_NAME}" == "windows" ]]; then
  if [[ "${ARCH_NAME}" != "amd64" ]]; then
    echo "Error: Prebuilt Windows binary is currently published for amd64 only (detected '${ARCH_NAME}')." >&2
    exit 1
  fi
  ASSET_NAME="cloud-cost-saver-windows-amd64.exe"
else
  ASSET_NAME="cloud-cost-saver-${OS_NAME}-${ARCH_NAME}"
fi

# 4. Check local binary cache
RELEASE_REPO="${CCS_RELEASE_REPO:-ukyen8/cloud-cost-saver}"
VERSION_TAG="${CCS_VERSION:-latest}"
CACHE_ROOT="${CCS_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/cloud-cost-saver}"
CACHE_BIN_DIR="${CACHE_ROOT}/bin/${VERSION_TAG}"
CACHED_BIN="${CACHE_BIN_DIR}/${BIN_FILENAME}"

if [[ -x "${CACHED_BIN}" && "${CCS_FORCE_DOWNLOAD:-0}" != "1" ]]; then
  exec "${CACHED_BIN}" "$@"
fi

# 5. Construct download URL
if [[ -n "${CCS_DOWNLOAD_BASE_URL:-}" ]]; then
  BASE_URL="${CCS_DOWNLOAD_BASE_URL%/}"
  BINARY_URL="${BASE_URL}/${ASSET_NAME}"
elif [[ "${VERSION_TAG}" == "latest" ]]; then
  BINARY_URL="https://github.com/${RELEASE_REPO}/releases/latest/download/${ASSET_NAME}"
else
  BINARY_URL="https://github.com/${RELEASE_REPO}/releases/download/${VERSION_TAG}/${ASSET_NAME}"
fi
SHA256_URL="${BINARY_URL}.sha256"

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${url}" -o "${dest}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "${dest}" "${url}"
  else
    echo "Error: Neither 'curl' nor 'wget' is available to download prebuilt cloud-cost-saver binary." >&2
    return 1
  fi
}

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${target}" | awk '{print tolower($NF)}'
  else
    echo ""
  fi
}

mkdir -p "${CACHE_BIN_DIR}"
TMP_DIR="$(mktemp -d "${CACHE_BIN_DIR}/.tmp.XXXXXX")"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

TMP_BIN="${TMP_DIR}/${ASSET_NAME}"
TMP_SHA="${TMP_DIR}/${ASSET_NAME}.sha256"

echo "Bootstrapping prebuilt cloud-cost-saver (${ASSET_NAME}, ${VERSION_TAG})..." >&2
if ! download_file "${BINARY_URL}" "${TMP_BIN}"; then
  echo "Error: Failed to download prebuilt cloud-cost-saver binary from '${BINARY_URL}'." >&2
  echo "Tip: Set CCS_VERSION to a published release tag, place 'cloud-cost-saver' on PATH, or build with 'cargo build --release'." >&2
  exit 1
fi

# 6. Verify SHA-256 checksum when published (or strictly when CCS_REQUIRE_SHA256=1)
if download_file "${SHA256_URL}" "${TMP_SHA}" 2>/dev/null; then
  EXPECTED_SHA="$(awk '{print tolower($1)}' "${TMP_SHA}" | head -n 1)"
  ACTUAL_SHA="$(compute_sha256 "${TMP_BIN}")"
  if [[ -z "${ACTUAL_SHA}" ]]; then
    echo "Error: Unable to verify SHA-256 checksum (missing sha256sum/shasum/openssl)." >&2
    exit 1
  fi
  if [[ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]]; then
    echo "Error: SHA-256 checksum mismatch for '${ASSET_NAME}'!" >&2
    echo "  Expected: ${EXPECTED_SHA}" >&2
    echo "  Actual:   ${ACTUAL_SHA}" >&2
    exit 1
  fi
elif [[ "${CCS_REQUIRE_SHA256:-0}" == "1" ]]; then
  echo "Error: Checksum file '${SHA256_URL}' not found while CCS_REQUIRE_SHA256=1." >&2
  exit 1
fi

chmod +x "${TMP_BIN}"
mv -f "${TMP_BIN}" "${CACHED_BIN}"

exec "${CACHED_BIN}" "$@"
