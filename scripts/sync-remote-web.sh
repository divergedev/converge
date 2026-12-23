#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${REPO_ROOT}/pkg/api/ui/remote-web.lock"
DIST_DIR="${REPO_ROOT}/pkg/api/ui/dist"
CHECK_ONLY=0

if [[ "${1:-}" == "--check" ]]; then
  CHECK_ONLY=1
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--check]" >&2
  exit 2
fi

if [[ ! -f "${LOCK_FILE}" ]]; then
  echo "[sync-remote-web] Missing lockfile: ${LOCK_FILE}" >&2
  exit 1
fi

REMOTE_WEB_VERSION="$(awk -F= '/^REMOTE_WEB_VERSION=/{print substr($0, index($0, "=") + 1)}' "${LOCK_FILE}" | tr -d '[:space:]')"
REMOTE_WEB_SHA256="$(awk -F= '/^REMOTE_WEB_SHA256=/{print substr($0, index($0, "=") + 1)}' "${LOCK_FILE}" | tr -d '[:space:]')"

if [[ ! "${REMOTE_WEB_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "[sync-remote-web] Invalid REMOTE_WEB_VERSION in lockfile: ${REMOTE_WEB_VERSION}" >&2
  exit 1
fi
if [[ ! "${REMOTE_WEB_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "[sync-remote-web] Invalid REMOTE_WEB_SHA256 in lockfile: ${REMOTE_WEB_SHA256}" >&2
  exit 1
fi

ARCHIVE_NAME="remote-web-${REMOTE_WEB_VERSION}.tar.gz"
DOWNLOAD_URL="https://github.com/divergedev/remote/releases/download/${REMOTE_WEB_VERSION}/${ARCHIVE_NAME}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

ARCHIVE_PATH="${TMPDIR}/${ARCHIVE_NAME}"
STAGE_DIR="${TMPDIR}/stage"
mkdir -p "${STAGE_DIR}"

echo "[sync-remote-web] Downloading ${DOWNLOAD_URL}"
curl -fsSL -o "${ARCHIVE_PATH}" "${DOWNLOAD_URL}"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${ARCHIVE_PATH}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${ARCHIVE_PATH}" | awk '{print $1}')"
else
  echo "[sync-remote-web] Neither sha256sum nor shasum is available." >&2
  exit 1
fi

if [[ "${ACTUAL_SHA}" != "${REMOTE_WEB_SHA256}" ]]; then
  echo "[sync-remote-web] SHA-256 mismatch for ${ARCHIVE_NAME}: expected ${REMOTE_WEB_SHA256}, got ${ACTUAL_SHA}" >&2
  exit 1
fi

# Reject symlinks, hardlinks, absolute paths, and parent-directory traversal before extracting.
while IFS= read -r listing; do
  if [[ "${listing}" =~ ^[lh] ]]; then
    echo "[sync-remote-web] Refusing archive entry (link): ${listing}" >&2
    exit 1
  fi
done < <(tar -tvzf "${ARCHIVE_PATH}")

while IFS= read -r entry; do
  if [[ "${entry}" == /* || "${entry}" == *".."* ]]; then
    echo "[sync-remote-web] Refusing unsafe archive path: ${entry}" >&2
    exit 1
  fi
done < <(tar -tzf "${ARCHIVE_PATH}")

if tar --help 2>&1 | grep -q -- '--no-same-owner'; then
  tar -xzf "${ARCHIVE_PATH}" --no-same-owner -C "${STAGE_DIR}"
else
  tar -xzf "${ARCHIVE_PATH}" -C "${STAGE_DIR}"
fi

# Verify extracted bundle invariants.
for required in index.html reset.css rnw-empty.css; do
  if [[ ! -f "${STAGE_DIR}/${required}" ]]; then
    echo "[sync-remote-web] Missing required file in bundle: ${required}" >&2
    exit 1
  fi
done

if [[ -s "${STAGE_DIR}/rnw-empty.css" ]]; then
  echo "[sync-remote-web] rnw-empty.css must be 0 bytes." >&2
  exit 1
fi

if find "${STAGE_DIR}" -type f -name '*.map' | grep -q .; then
  echo "[sync-remote-web] Refusing source map files in embedded bundle." >&2
  exit 1
fi

js_found=0
while IFS= read -r -d '' js_file; do
  js_found=1
  for forbidden in localStorage sessionStorage indexedDB document.write; do
    if grep -qF "${forbidden}" "${js_file}"; then
      echo "[sync-remote-web] Forbidden sink '${forbidden}' found in ${js_file}" >&2
      exit 1
    fi
  done
done < <(find "${STAGE_DIR}/_expo/static/js/web" -type f -name '*.js' -print0 2>/dev/null)

if [[ "${js_found}" -eq 0 ]]; then
  echo "[sync-remote-web] No web JS bundle found under _expo/static/js/web/." >&2
  exit 1
fi

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  if [[ ! -d "${DIST_DIR}" ]]; then
    echo "[sync-remote-web] Missing ${DIST_DIR}" >&2
    exit 1
  fi
  if ! diff -ruN "${STAGE_DIR}" "${DIST_DIR}"; then
    echo "[sync-remote-web] Embedded UI drift detected between ${DIST_DIR} and ${ARCHIVE_NAME}." >&2
    exit 1
  fi
  echo "[sync-remote-web] OK: ${DIST_DIR} matches ${ARCHIVE_NAME} (${ACTUAL_SHA})"
  exit 0
fi

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"
cp -R "${STAGE_DIR}/." "${DIST_DIR}/"
echo "[sync-remote-web] Synced ${DIST_DIR} to ${ARCHIVE_NAME} (${ACTUAL_SHA})"
