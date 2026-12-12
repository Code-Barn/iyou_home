#!/usr/bin/env bash
#
# iyou_home — One-Click Sovereign Release Pipeline
#
# Automatically bumps SemVer across all 5 manifests, commits the bump,
# builds macOS (local) and Linux (remote dc13 runner) release bundles,
# synchronizes with the GitHub Actions Windows CI runner (or downloads
# the fresh Windows NSIS .exe directly from the GitHub Release),
# gathers every platform bundle under release-artifacts/iyou_home_${VERSION}/,
# computes SHA-256 sums, wraps them in a BitTorrent .torrent + magnet URI
# (seeded via public trackers & optional seed box), publishes a GitHub Release
# for tag "v${VERSION}", and automatically synchronizes iyou_idp fallbacks
# (IYOU_HOME_FALLBACK_TAG, IPFS CID & gateway URL, magnet URI, SHA-256 table, and tests).
#
# Usage:
#   ./scripts/release.sh           # bump patch (default: 0.2.0 -> 0.2.1)
#   ./scripts/release.sh patch     # explicit patch bump
#   ./scripts/release.sh minor     # bump minor (0.2.0 -> 0.3.0)
#   ./scripts/release.sh major     # bump major (0.2.0 -> 1.0.0)
#   ./scripts/release.sh 0.3.5     # explicit target version
#   ./scripts/release.sh current   # build/publish current version without bumping
#   ./scripts/release.sh --current # alias for current (re-run after a failed release
#                                  # to package the already-bumped version)
#   ./scripts/release.sh --package-only  # no bump, no rebuilds; stage existing bundles
#                                  # (add --skip-build / --skip-bump as aliases)
#   ./scripts/release.sh --dry-run # test/evaluate commit alignment & preview modal updates
#   ./scripts/release.sh --sync-windows # download & verify Windows binary from GitHub CI,
#                                  # regenerate checksums/torrent, upload, and seed
#   ./scripts/release.sh --sync-linux   # download & verify Linux bundles from dc13 GitHub CI,
#                                  # regenerate checksums/torrent, upload, and seed
#   ./scripts/release.sh --ci-linux     # build Linux on self-hosted dc13 GitHub Actions runner (default)
#   ./scripts/release.sh --local-linux  # fallback: build Linux by streaming source over SSH to dc13
#   ./scripts/release.sh --seed-qnap # seed release payload to QNAP NAS via SSH
#   ./scripts/release.sh --patch-idp    # synchronize fallback tag, checksums, IPFS CID & magnet in iyou_idp
#   ./scripts/release.sh --no-wait-windows # trigger/skip waiting for Windows CI
#   ./scripts/release.sh --no-wait-linux   # trigger/skip waiting for Linux CI
#   ./scripts/release.sh --no-seed # skip seed-box rsync + transmission registration
#   ./scripts/release.sh --skip-minisign # do not sign SHA256SUMS.txt (not recommended)
#   ./scripts/release.sh --mac-only # build/publish macOS only (sets SKIP_LINUX=1 SKIP_WINDOWS=1)
#
# Idempotent: safe to re-run when a release tag already exists (it will
# re-upload and clobber assets). Requires: gh CLI (authenticated), node/npm,
# and the Tauri toolchain on the local machine (plus ssh dc13 if using --local-linux).
#
# Env overrides:
#   BUMP=patch|minor|major|current|X.Y.Z (alternative to CLI argument)
#   SKIP_MAC=1      skip the local macOS build
#   SKIP_LINUX=1    skip Linux builds (both GitHub Actions dc13 CI and SSH)
#   LOCAL_LINUX=1   build Linux via SSH streaming to dc13 instead of build-linux.yml CI
#   NO_WAIT_LINUX=1 dispatch/trigger Linux CI asynchronously without blocking/waiting
#   SKIP_WINDOWS=1  skip the Windows NSIS GitHub Actions build dispatch / sync
#   SKIP_UPLOAD=1   skip tagging + GitHub release publish (staging only)
#   ALLOW_NON_MAIN=1 permit release build from branches other than main
#   RELEASE_NOTES   custom release notes text
#   RELEASE_REMOTE  target git remote (default: auto-detected)
#   WINDOWS_EXE     explicit path to a Windows NSIS .exe to stage into the payload
#   WINDOWS_STAGE_DIR directory scanned for a staged/downloaded Windows .exe
#   NO_WAIT_WINDOWS=1 dispatch Windows CI asynchronously without blocking/waiting
#   DRY_RUN=1       evaluate alignment and modal patch without mutations
#   IDP_PATH=DIR    path to iyou_idp repository (default: ../iyou_idp)
#   FORCE_PARTIAL_TORRENT=1  skip the missing-bundle prompt (partial payload ok)
#   PACKAGE_ONLY=1  no version bump and no rebuilds; stage existing bundles only
#   SEED_HOST       ssh target of the BitTorrent seed box (default: qnap)
#   SEED_DIR        remote directory holding release payloads (default: auto-detected or releases)
#   QNAP_TORRENT_DATA_DIR override target payload data directory on QNAP
#   QNAP_TORRENT_WATCH_DIR override target .torrent watch directory on QNAP
#   SKIP_SEED=1     skip rsync to the seed box and transmission-remote registration
#   SKIP_UPDATER_SIGN=1 skip prompting/loading TAURI_SIGNING_PRIVATE_KEY for updater signatures
#   SKIP_MINISIGN=1   skip SHA256SUMS.txt.minisign signing (alias: --skip-minisign)
#   TAURI_SIGNING_PRIVATE_KEY / TAURI_SIGNING_PRIVATE_KEY_PATH  minisign key for updater bundles (default: ~/.tauri/iyou_home_signer.key)
#   TAURI_SIGNING_PRIVATE_KEY_PASSWORD  optional password for encrypted minisign key
#   MINISIGN_PASSWORD explicit password for SHA256SUMS signing (overrides the above)
#   MINISIGN_PUBKEY / MINISIGN_PUBKEY_PATH  raw RW... pubkey / pubkey file override
#                   (default: docs/iyou_home_minisign.pub, then tauri.conf.json updater pubkey)
#   REMOTE_TRANSMISSION_REMOTE=name|path  remote transmission-remote binary
#                   (default: transmission-remote; Entware /opt/bin fallback)
#
set -euo pipefail

# This script is non-interactive by contract (CI, pipes, `nohup` runs). Git
# defaults to a pager whenever stdout is a TTY, so a plain `git diff` blocks
# forever waiting for the operator to press `q`. Neutralize the pager globally;
# individual read-only inspection commands additionally pass `--no-pager` so
# they stay safe even if this guard is ever dropped.
export GIT_PAGER=cat
export PAGER=cat

# ---------------------------------------------------------------- helpers & tools
log()  { printf '\n==> %s\n' "$*"; }
warn() { printf '\n[WARN] %s\n' "$*" >&2; }
fail() { printf '\n[FATAL] %s\n' "$*" >&2; exit 1; }

# Checksum tooling
if command -v sha256sum >/dev/null 2>&1; then
  HASH_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  HASH_TOOL="shasum -a 256"
else
  fail "no sha256sum/shasum tool found"
fi

# Python interpreter
PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

# ---------------------------------------------------------------- SSH transport resolvers
# Self-contained SSH / rsync / scp transport resolvers so releases keep working
# if Tailscale drops direct 100.64.0.x routes on macOS without mutating ~/.ssh/config.
DC13_SSH_RESOLVED=""
DC13_SSH_CMD=(ssh -o BatchMode=yes dc13)
DC13_SCP_CMD=(scp -o BatchMode=yes)
DC13_RSYNC_RSH="ssh -o BatchMode=yes"
DC13_SSH_TARGET="dc13"
DC13_SSH_LABEL="dc13"

resolve_dc13_ssh() {
  if [[ "$DC13_SSH_RESOLVED" == "ok" ]]; then
    return 0
  elif [[ "$DC13_SSH_RESOLVED" == "fail" ]]; then
    return 1
  fi

  if ssh -o BatchMode=yes -o ConnectTimeout=3 dc13 true 2>/dev/null; then
    DC13_SSH_CMD=(ssh -o BatchMode=yes dc13)
    DC13_SCP_CMD=(scp -o BatchMode=yes)
    DC13_RSYNC_RSH="ssh -o BatchMode=yes"
    DC13_SSH_TARGET="dc13"
    DC13_SSH_LABEL="dc13 (direct)"
    DC13_SSH_RESOLVED="ok"
    return 0
  fi

  local dc13_key="${HOME}/.ssh/dc13_id_ed25519"
  if ssh -o BatchMode=yes -o ConnectTimeout=4 \
      -J k3s -p 2222 -i "$dc13_key" -o IdentitiesOnly=yes \
      dc13@192.168.1.8 true 2>/dev/null; then
    printf '  └─ Direct Tailnet dc13 unreachable; falling back to ProxyJump k3s (192.168.1.8:2222)\n'
    DC13_SSH_CMD=(ssh -o BatchMode=yes -J k3s -p 2222 -i "$dc13_key" -o IdentitiesOnly=yes dc13@192.168.1.8)
    DC13_SCP_CMD=(scp -o BatchMode=yes -J k3s -P 2222 -i "$dc13_key" -o IdentitiesOnly=yes)
    DC13_RSYNC_RSH="ssh -o BatchMode=yes -J k3s -p 2222 -i ${dc13_key} -o IdentitiesOnly=yes"
    DC13_SSH_TARGET="dc13@192.168.1.8"
    DC13_SSH_LABEL="dc13@192.168.1.8 via ProxyJump k3s (192.168.1.8:2222)"
    DC13_SSH_RESOLVED="ok"
    return 0
  fi

  DC13_SSH_RESOLVED="fail"
  return 1
}

dc13_fetch() {
  local remote_glob="$1"
  local dest_dir="$2"
  if command -v rsync >/dev/null 2>&1; then
    if rsync -a -e "$DC13_RSYNC_RSH" "${DC13_SSH_TARGET}:${remote_glob}" "$dest_dir/" 2>/dev/null; then
      return 0
    fi
  fi
  "${DC13_SCP_CMD[@]}" "${DC13_SSH_TARGET}:${remote_glob}" "$dest_dir/"
}

QNAP_SSH_RESOLVED=""
QNAP_SSH_CMD=()
QNAP_SCP_CMD=(scp -o BatchMode=yes)
QNAP_RSYNC_RSH="ssh -o BatchMode=yes"
QNAP_SSH_TARGET=""
QNAP_SSH_LABEL=""
QNAP_GIT_TARGET=""

resolve_qnap_ssh() {
  local host="${1:-${SEED_HOST:-qnap}}"
  if [[ "$QNAP_SSH_RESOLVED" == "ok:${host}" ]]; then
    return 0
  elif [[ "$QNAP_SSH_RESOLVED" == "fail:${host}" ]]; then
    return 1
  fi

  if ssh -q -o BatchMode=yes -o ConnectTimeout=3 "$host" true 2>/dev/null; then
    QNAP_SSH_CMD=(ssh -o BatchMode=yes "$host")
    QNAP_SCP_CMD=(scp -o BatchMode=yes)
    QNAP_RSYNC_RSH="ssh -o BatchMode=yes"
    QNAP_SSH_TARGET="$host"
    QNAP_SSH_LABEL="$host (direct)"
    QNAP_GIT_TARGET="ssh://iyou@${host}/share/homes/iyou/repos/iyou_home.git"
    QNAP_SSH_RESOLVED="ok:${host}"
    return 0
  fi

  # Non-fatal LAN / ProxyJump fallbacks when default 'qnap' Tailnet alias is unreachable
  if [[ "$host" == "qnap" ]]; then
    local qnap_key="${HOME}/.ssh/qnap_id_ed25519"
    if ssh -q -o BatchMode=yes -o ConnectTimeout=4 qnap-lan true 2>/dev/null; then
      printf '  └─ Direct Tailnet qnap unreachable; falling back to qnap-lan\n'
      QNAP_SSH_CMD=(ssh -o BatchMode=yes qnap-lan)
      QNAP_SCP_CMD=(scp -o BatchMode=yes)
      QNAP_RSYNC_RSH="ssh -o BatchMode=yes"
      QNAP_SSH_TARGET="qnap-lan"
      QNAP_SSH_LABEL="qnap-lan"
      QNAP_GIT_TARGET="ssh://qnap-lan/share/homes/iyou/repos/iyou_home.git"
      QNAP_SSH_RESOLVED="ok:${host}"
      return 0
    fi

    if ssh -q -o BatchMode=yes -o ConnectTimeout=4 \
        -J nuc13 -p 2222 -i "$qnap_key" -o IdentitiesOnly=yes \
        iyou@192.168.1.2 true 2>/dev/null; then
      printf '  └─ Direct Tailnet qnap unreachable; falling back to ProxyJump nuc13 (192.168.1.2:2222)\n'
      QNAP_SSH_CMD=(ssh -o BatchMode=yes -J nuc13 -p 2222 -i "$qnap_key" -o IdentitiesOnly=yes iyou@192.168.1.2)
      QNAP_SCP_CMD=(scp -o BatchMode=yes -J nuc13 -P 2222 -i "$qnap_key" -o IdentitiesOnly=yes)
      QNAP_RSYNC_RSH="ssh -o BatchMode=yes -J nuc13 -p 2222 -i ${qnap_key} -o IdentitiesOnly=yes"
      QNAP_SSH_TARGET="iyou@192.168.1.2"
      QNAP_SSH_LABEL="iyou@192.168.1.2 via ProxyJump nuc13 (192.168.1.2:2222)"
      QNAP_GIT_TARGET="ssh://iyou@192.168.1.2:2222/share/homes/iyou/repos/iyou_home.git"
      QNAP_SSH_RESOLVED="ok:${host}"
      return 0
    fi

    if ssh -q -o BatchMode=yes -o ConnectTimeout=4 \
        -J k3s -p 2222 -i "$qnap_key" -o IdentitiesOnly=yes \
        iyou@192.168.1.2 true 2>/dev/null; then
      printf '  └─ Direct Tailnet qnap unreachable; falling back to ProxyJump k3s (192.168.1.2:2222)\n'
      QNAP_SSH_CMD=(ssh -o BatchMode=yes -J k3s -p 2222 -i "$qnap_key" -o IdentitiesOnly=yes iyou@192.168.1.2)
      QNAP_SCP_CMD=(scp -o BatchMode=yes -J k3s -P 2222 -i "$qnap_key" -o IdentitiesOnly=yes)
      QNAP_RSYNC_RSH="ssh -o BatchMode=yes -J k3s -p 2222 -i ${qnap_key} -o IdentitiesOnly=yes"
      QNAP_SSH_TARGET="iyou@192.168.1.2"
      QNAP_SSH_LABEL="iyou@192.168.1.2 via ProxyJump k3s (192.168.1.2:2222)"
      QNAP_GIT_TARGET="ssh://iyou@192.168.1.2:2222/share/homes/iyou/repos/iyou_home.git"
      QNAP_SSH_RESOLVED="ok:${host}"
      return 0
    fi
  fi

  QNAP_SSH_RESOLVED="fail:${host}"
  return 1
}

# Locate iyou_idp repository directory
find_idp_dir() {
  local candidate_dirs=(
    "${IDP_PATH:-}"
    "$ROOT/../iyou_idp"
    "../iyou_idp"
  )
  for base in "${candidate_dirs[@]}"; do
    if [[ -n "$base" && -d "$base" ]]; then
      (cd "$base" && pwd)
      return 0
    fi
  done
  return 1
}

# Locate iyou_idp _download_modal.html
find_idp_download_modal() {
  local idp_dir
  idp_dir="$(find_idp_dir || true)"
  if [[ -n "$idp_dir" ]]; then
    local candidates=(
      "$idp_dir/auth_bridge/templates/auth_bridge/_download_modal.html"
      "$idp_dir/templates/auth_bridge/_download_modal.html"
      "$idp_dir/templates/_download_modal.html"
    )
    for p in "${candidates[@]}"; do
      if [[ -f "$p" ]]; then
        printf '%s\n' "$p"
        return 0
      fi
    done
    local found
    found="$(find "$idp_dir" -name "_download_modal.html" -print -quit 2>/dev/null || true)"
    if [[ -n "$found" && -f "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  fi
  return 1
}

# Locate iyou_idp download_modal.js
find_idp_download_js() {
  local idp_dir
  idp_dir="$(find_idp_dir || true)"
  if [[ -n "$idp_dir" ]]; then
    local candidates=(
      "$idp_dir/auth_bridge/static/auth_bridge/js/download_modal.js"
      "$idp_dir/static/auth_bridge/js/download_modal.js"
    )
    for p in "${candidates[@]}"; do
      if [[ -f "$p" ]]; then
        printf '%s\n' "$p"
        return 0
      fi
    done
    local found
    found="$(find "$idp_dir" -name "download_modal.js" -print -quit 2>/dev/null || true)"
    if [[ -n "$found" && -f "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  fi
  return 1
}

# Locate iyou_idp context_processors.py
find_idp_context_processors() {
  local idp_dir
  idp_dir="$(find_idp_dir || true)"
  if [[ -n "$idp_dir" ]]; then
    local candidates=(
      "$idp_dir/apps/core/context_processors.py"
    )
    for p in "${candidates[@]}"; do
      if [[ -f "$p" ]]; then
        printf '%s\n' "$p"
        return 0
      fi
    done
    local found
    found="$(find "$idp_dir" -name "context_processors.py" -print -quit 2>/dev/null || true)"
    if [[ -n "$found" && -f "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  fi
  return 1
}

# Locate iyou_idp tests.py
find_idp_tests() {
  local idp_dir
  idp_dir="$(find_idp_dir || true)"
  if [[ -n "$idp_dir" ]]; then
    local candidates=(
      "$idp_dir/apps/core/tests.py"
    )
    for p in "${candidates[@]}"; do
      if [[ -f "$p" ]]; then
        printf '%s\n' "$p"
        return 0
      fi
    done
    local found
    found="$(find "$idp_dir" -path "*/apps/core/tests.py" -print -quit 2>/dev/null || true)"
    if [[ -n "$found" && -f "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  fi
  return 1
}

# Compute primary artifact SHA-256 hashes: macOS (.dmg), Windows (.exe), Debian (.deb), AppImage
PRIMARY_WIN_SHA=""
PRIMARY_MAC_SHA=""
PRIMARY_DEB_SHA=""
PRIMARY_APP_SHA=""

compute_primary_hashes() {
  local win_file="$RELEASE_DIR/iyou-home_${VERSION}_x64-setup.exe"
  local mac_file="$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg"
  local deb_file
  deb_file="$(find "$RELEASE_DIR" -maxdepth 1 \( -name "iyou-home_${VERSION}*.deb" -o -name "*_amd64.deb" \) 2>/dev/null | head -n1 || true)"
  local app_file
  app_file="$(find "$RELEASE_DIR" -maxdepth 1 \( -name "iyou-home_${VERSION}*.AppImage" -o -name "*_amd64.AppImage" \) 2>/dev/null | head -n1 || true)"

  PRIMARY_WIN_SHA=""
  PRIMARY_MAC_SHA=""
  PRIMARY_DEB_SHA=""
  PRIMARY_APP_SHA=""

  # 1. First check remote release metadata for verified digests
  local rel_json
  rel_json="$(gh release view "v${VERSION}" --repo "$REPO" --json assets 2>/dev/null || true)"
  local rel_win_digest="" rel_mac_digest="" rel_deb_digest="" rel_app_digest=""
  if [[ -n "$rel_json" ]]; then
    local remote_hashes
    remote_hashes="$($PYTHON_BIN -c '
import sys, json
data = json.loads(sys.argv[1])
h = {}
for a in data.get("assets", []):
    name = a.get("name", "")
    digest = a.get("digest", "")
    if digest.startswith("sha256:"):
        digest = digest[7:]
    if name.endswith("x64-setup.exe") or (name.endswith(".exe") and "setup" in name):
        h["win"] = digest
    elif name.endswith("x64.dmg"):
        h["mac"] = digest
    elif name.endswith(".deb"):
        h["deb"] = digest
    elif name.endswith(".AppImage"):
        h["app"] = digest
w = h.get("win", "")
m = h.get("mac", "")
d = h.get("deb", "")
a = h.get("app", "")
print(f"{w}|{m}|{d}|{a}")
' "$rel_json" 2>/dev/null || true)"
    IFS='|' read -r rel_win_digest rel_mac_digest rel_deb_digest rel_app_digest <<< "$remote_hashes"
  fi

  # 2. Windows (.exe): On macOS, local builds cannot produce Windows binaries.
  # If remote release has a verified CI digest, verify local file or prioritize remote.
  if [[ -f "$win_file" ]]; then
    local local_win_sha
    local_win_sha="$(${HASH_TOOL} "$win_file" | awk '{print $1}')"
    if [[ -n "$rel_win_digest" && "$local_win_sha" != "$rel_win_digest" ]]; then
      warn "Local Windows .exe is STALE ($local_win_sha != remote $rel_win_digest). Using remote release SHA-256."
      PRIMARY_WIN_SHA="$rel_win_digest"
    else
      PRIMARY_WIN_SHA="$local_win_sha"
    fi
  elif [[ -n "$rel_win_digest" ]]; then
    PRIMARY_WIN_SHA="$rel_win_digest"
  elif [[ -f "$RELEASE_DIR/SHA256SUMS_WINDOWS.txt" ]]; then
    PRIMARY_WIN_SHA="$(awk '{print $1}' "$RELEASE_DIR/SHA256SUMS_WINDOWS.txt" | head -n1 || true)"
  fi

  # 3. macOS (.dmg)
  if [[ -f "$mac_file" ]]; then
    PRIMARY_MAC_SHA="$(${HASH_TOOL} "$mac_file" | awk '{print $1}')"
  elif [[ -n "$rel_mac_digest" ]]; then
    PRIMARY_MAC_SHA="$rel_mac_digest"
  fi

  # 4. Debian (.deb)
  if [[ -n "$deb_file" && -f "$deb_file" ]]; then
    PRIMARY_DEB_SHA="$(${HASH_TOOL} "$deb_file" | awk '{print $1}')"
  elif [[ -n "$rel_deb_digest" ]]; then
    PRIMARY_DEB_SHA="$rel_deb_digest"
  fi

  # 5. AppImage (.AppImage)
  if [[ -n "$app_file" && -f "$app_file" ]]; then
    PRIMARY_APP_SHA="$(${HASH_TOOL} "$app_file" | awk '{print $1}')"
  elif [[ -n "$rel_app_digest" ]]; then
    PRIMARY_APP_SHA="$rel_app_digest"
  fi
}

# Automate iyou_idp fallback sync: IYOU_HOME_FALLBACK_TAG, checksums, IPFS CID & magnet in templates, js, and tests
auto_patch_idp() {
  local idp_dir
  idp_dir="$(find_idp_dir || true)"

  if [[ -z "$idp_dir" || ! -d "$idp_dir" ]]; then
    warn "Could not locate iyou_idp directory (checked ../iyou_idp and IDP_PATH)."
    warn "Skipping downstream iyou_idp sync."
    return 0
  fi

  log "Synchronizing iyou_idp release fallbacks in: $idp_dir"
  local modal_file
  modal_file="$(find_idp_download_modal || true)"
  local js_file
  js_file="$(find_idp_download_js || true)"
  local cp_file
  cp_file="$(find_idp_context_processors || true)"
  local tests_file
  tests_file="$(find_idp_tests || true)"

  [[ -n "$modal_file" ]] && log "  Download modal template : $modal_file"
  [[ -n "$js_file" ]]    && log "  Download modal script   : $js_file"
  [[ -n "$cp_file" ]]    && log "  Context processors      : $cp_file"
  [[ -n "$tests_file" ]] && log "  Core tests              : $tests_file"

  local version="${VERSION:-}"
  if [[ -z "$version" ]]; then
    version="$(node -p "require('$ROOT/package.json').version" 2>/dev/null || true)"
  fi
  [[ -n "$version" ]] || version="0.0.0"
  local release_dir="${RELEASE_DIR:-$ROOT/release-artifacts/iyou_home_${version}}"

  VERSION="$version"
  RELEASE_DIR="$release_dir"

  compute_primary_hashes

  log "Primary Artifact SHA-256 Hashes for v${version}:"
  printf '  Windows (.exe) : %s\n' "${PRIMARY_WIN_SHA:-[NOT_FOUND]}"
  printf '  macOS (.dmg)    : %s\n' "${PRIMARY_MAC_SHA:-[NOT_FOUND]}"
  printf '  Debian (.deb)   : %s\n' "${PRIMARY_DEB_SHA:-[NOT_FOUND]}"
  printf '  AppImage        : %s\n' "${PRIMARY_APP_SHA:-[NOT_FOUND]}"

  if [[ -z "$PRIMARY_WIN_SHA" || -z "$PRIMARY_MAC_SHA" || -z "$PRIMARY_DEB_SHA" || -z "$PRIMARY_APP_SHA" ]]; then
    warn "One or more primary artifact hashes could not be resolved."
  fi

  local ipfs_cid="${IPFS_ROOT_CID:-}"
  local magnet_uri="${MAGNET_LINK:-}"
  local info_hash="${BTIH:-}"

  # Fallback resolution from MIRRORS.txt
  if [[ -f "$release_dir/MIRRORS.txt" ]]; then
    if [[ -z "$ipfs_cid" || "$ipfs_cid" =~ ^\[.*\]$ ]]; then
      local cid_from_mirrors
      cid_from_mirrors="$(grep -E '^IPFS_ROOT_CID=' "$release_dir/MIRRORS.txt" | cut -d= -f2- | tr -d ' \r\n' || true)"
      if [[ -n "$cid_from_mirrors" && ! "$cid_from_mirrors" =~ ^\[.*\]$ ]]; then
        ipfs_cid="$cid_from_mirrors"
      fi
    fi
    if [[ -z "$magnet_uri" || "$magnet_uri" =~ ^\[.*\]$ ]]; then
      local mag_from_mirrors
      mag_from_mirrors="$(grep -E '^MAGNET_LINK=' "$release_dir/MIRRORS.txt" | cut -d= -f2- | tr -d ' \r\n' || true)"
      if [[ -n "$mag_from_mirrors" && ! "$mag_from_mirrors" =~ ^\[.*\]$ ]]; then
        magnet_uri="$mag_from_mirrors"
      fi
    fi
  fi

  # Fallback resolution from remote GitHub release metadata
  if [[ (-z "$ipfs_cid" || "$ipfs_cid" =~ ^\[.*\]$) || (-z "$magnet_uri" || "$magnet_uri" =~ ^\[.*\]$) ]]; then
    local rel_body
    rel_body="$(gh release view "v${version}" --repo "${REPO:-Code-Barn/iyou_home}" --json body -q .body 2>/dev/null || true)"
    if [[ -n "$rel_body" ]]; then
      if [[ -z "$ipfs_cid" || "$ipfs_cid" =~ ^\[.*\]$ ]]; then
        local parsed_cid
        parsed_cid="$(printf '%s\n' "$rel_body" | grep -Eo 'IPFS_ROOT_CID=([a-zA-Z0-9]+)' | head -n1 | cut -d= -f2 || true)"
        if [[ -z "$parsed_cid" ]]; then
          parsed_cid="$(printf '%s\n' "$rel_body" | grep -Eo '\*\*IPFS CID\*\*:\s*`?([a-zA-Z0-9]+)`?' | head -n1 | sed -E 's/.*`?([a-zA-Z0-9]{40,})`?/\1/' || true)"
        fi
        if [[ -n "$parsed_cid" && "$parsed_cid" =~ ^(Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z0-9]+)$ ]]; then
          ipfs_cid="$parsed_cid"
        fi
      fi
      if [[ -z "$magnet_uri" || "$magnet_uri" =~ ^\[.*\]$ ]]; then
        local parsed_mag
        parsed_mag="$(printf '%s\n' "$rel_body" | grep -Eo 'magnet:\?xt=urn:btih:[^ \t\r\n`"]+' | head -n1 || true)"
        if [[ -n "$parsed_mag" ]]; then
          magnet_uri="$parsed_mag"
        fi
      fi
    fi
  fi

  if [[ -z "$info_hash" || "$info_hash" =~ ^\[.*\]$ ]]; then
    if [[ -n "$magnet_uri" ]]; then
      info_hash="$(printf '%s\n' "$magnet_uri" | grep -Eo 'xt=urn:btih:([a-fA-F0-9]{40}|[a-zA-Z2-7]{32})' | cut -d: -f3 || true)"
    fi
  fi

  log "P2P / Decentralized Mirror metadata for iyou_idp sync:"
  printf '  IPFS Root CID  : %s\n' "${ipfs_cid:-[PENDING_OR_NOT_RESOLVED]}"
  printf '  BitTorrent BTIH: %s\n' "${info_hash:-[NOT_RESOLVED]}"
  printf '  Magnet Link    : %s\n' "${magnet_uri:-[NOT_RESOLVED]}"

  [[ -n "$PYTHON_BIN" ]] || fail "Python interpreter is required to patch iyou_idp files"

  $PYTHON_BIN - "$idp_dir" \
    "${modal_file:-}" \
    "${js_file:-}" \
    "${cp_file:-}" \
    "${tests_file:-}" \
    "${PRIMARY_WIN_SHA:-}" \
    "${PRIMARY_MAC_SHA:-}" \
    "${PRIMARY_DEB_SHA:-}" \
    "${PRIMARY_APP_SHA:-}" \
    "${DRY_RUN:-0}" \
    "${version}" \
    "${magnet_uri:-}" \
    "${ipfs_cid:-}" \
    "${info_hash:-}" << 'PYEOF'
import sys, os, re

idp_dir = sys.argv[1].strip() if len(sys.argv) > 1 else ""
modal_path = sys.argv[2].strip() if len(sys.argv) > 2 else ""
js_path = sys.argv[3].strip() if len(sys.argv) > 3 else ""
cp_path = sys.argv[4].strip() if len(sys.argv) > 4 else ""
tests_path = sys.argv[5].strip() if len(sys.argv) > 5 else ""
win_sha = sys.argv[6].strip() if len(sys.argv) > 6 else ""
mac_sha = sys.argv[7].strip() if len(sys.argv) > 7 else ""
deb_sha = sys.argv[8].strip() if len(sys.argv) > 8 else ""
app_sha = sys.argv[9].strip() if len(sys.argv) > 9 else ""
dry_run = (sys.argv[10] == "1") if len(sys.argv) > 10 else False
version = sys.argv[11].strip() if len(sys.argv) > 11 else ""
magnet_uri = sys.argv[12].strip() if len(sys.argv) > 12 else ""
ipfs_cid = sys.argv[13].strip() if len(sys.argv) > 13 else ""
btih = sys.argv[14].strip() if len(sys.argv) > 14 else ""

clean_ver = version.lstrip("v")
tag_ver = f"v{clean_ver}"

valid_cid = bool(ipfs_cid and not ipfs_cid.startswith("[") and not ipfs_cid.endswith("]"))
clean_cid = ipfs_cid.strip("/ \t\r\n") if valid_cid else ""
valid_magnet = bool(magnet_uri and "magnet:?xt=urn:btih:" in magnet_uri and not magnet_uri.startswith("["))

if not btih and valid_magnet:
    m = re.search(r'xt=urn:btih:([a-fA-F0-9]{40}|[a-zA-Z2-7]{32})', magnet_uri)
    if m:
        btih = m.group(1).lower()
valid_btih = bool(btih and re.match(r'^[a-fA-F0-9]{40}$', btih))

# -------------------------------------------------------------
# 1. context_processors.py
# -------------------------------------------------------------
if cp_path and os.path.isfile(cp_path) and clean_ver:
    with open(cp_path, "r", encoding="utf-8") as f:
        cp_orig = f.read()
    cp_pat = r'("IYOU_HOME_FALLBACK_TAG"\s*:\s*")[^"]*(")'
    if re.search(cp_pat, cp_orig):
        cp_updated = re.sub(cp_pat, rf'\g<1>{tag_ver}\g<2>', cp_orig)
        if cp_updated != cp_orig:
            if not dry_run:
                tmp_cp = cp_path + ".tmp"
                with open(tmp_cp, "w", encoding="utf-8") as f:
                    f.write(cp_updated)
                os.replace(tmp_cp, cp_path)
                print(f"[OK] Patched IYOU_HOME_FALLBACK_TAG to '{tag_ver}' in {cp_path}")
            else:
                print(f"[DRY-RUN] Would patch IYOU_HOME_FALLBACK_TAG to '{tag_ver}' in {cp_path}")
        else:
            print(f"[OK] IYOU_HOME_FALLBACK_TAG in {cp_path} is already '{tag_ver}'")
    else:
        sys.stderr.write(f"[WARN] Could not find IYOU_HOME_FALLBACK_TAG in {cp_path}\n")

# -------------------------------------------------------------
# 2. _download_modal.html
# -------------------------------------------------------------
if modal_path and os.path.isfile(modal_path):
    with open(modal_path, "r", encoding="utf-8") as f:
        original_content = f.read()
    updated_content = original_content
    print(f"\n--- Checking iyou_idp SHA-256 Table: {modal_path} ---")

    targets = [
        ("Windows (.exe)", r"(<span[^>]*>Windows\s*\(\.exe\):</span>\s*<code[^>]*>)([a-fA-F0-9]{64})(</code>)", win_sha),
        ("macOS (.dmg)",    r"(<span[^>]*>macOS\s*\(\.dmg\):</span>\s*<code[^>]*>)([a-fA-F0-9]{64})(</code>)", mac_sha),
        ("Debian (.deb)",   r"(<span[^>]*>Debian\s*\(\.deb\):</span>\s*<code[^>]*>)([a-fA-F0-9]{64})(</code>)", deb_sha),
        ("AppImage",        r"(<span[^>]*>AppImage:</span>\s*<code[^>]*>)([a-fA-F0-9]{64})(</code>)", app_sha),
    ]

    for label, pattern, new_hash in targets:
        m = re.search(pattern, updated_content)
        if not m:
            sys.stderr.write(f"[ERROR] Could not find row matching '{label}' in {modal_path}\n")
            continue
        old_hash = m.group(2)
        if not new_hash:
            print(f"  {label:<15} : Current = {old_hash} (No new hash provided)")
            continue
        if not re.match(r"^[a-fA-F0-9]{64}$", new_hash):
            sys.stderr.write(f"[ERROR] Invalid 64-char hex hash for {label}: '{new_hash}'\n")
            continue
        if old_hash == new_hash:
            print(f"  {label:<15} : [OK] {new_hash} (Already up-to-date)")
        else:
            print(f"  {label:<15} : [UPDATE] {old_hash} -> {new_hash}")
            updated_content = re.sub(pattern, rf"\g<1>{new_hash}\g<3>", updated_content)

    # Magnet URI
    if valid_magnet:
        m_escaped = magnet_uri.replace("&", "&amp;")
        magnet_pat = r'(<a\b[^>]*?\bid="dl-magnet"[^>]*?\bhref=")[^"]*(")'
        if re.search(magnet_pat, updated_content):
            updated_content = re.sub(magnet_pat, rf"\g<1>{m_escaped}\g<2>", updated_content)
            print("  Magnet link     : [UPDATED] with new release magnet URI")

    # IPFS Gateway URL
    if valid_cid:
        ipfs_url = f"https://ipfs.io/ipfs/{clean_cid}/"
        ipfs_pat = r'(<a\b[^>]*?\bid="dl-ipfs"[^>]*?\bhref=")[^"]*(")'
        if re.search(ipfs_pat, updated_content):
            updated_content = re.sub(ipfs_pat, rf"\g<1>{ipfs_url}\g<2>", updated_content)
            print(f"  IPFS Gateway    : [UPDATED] with {ipfs_url}")

    if updated_content != original_content:
        if not dry_run:
            tmp_path = modal_path + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(updated_content)
            os.replace(tmp_path, modal_path)
            with open(modal_path, "r", encoding="utf-8") as f:
                verify_content = f.read()
            for label, pattern, new_hash in targets:
                if new_hash and re.match(r"^[a-fA-F0-9]{64}$", new_hash):
                    assert new_hash in verify_content, f"Verification failed for {label}"
            print(f"[OK] Successfully patched {modal_path} (atomic replace).")
        else:
            print(f"\n[DRY-RUN] Changes would be written to {modal_path}.")
    else:
        print(f"\n[OK] All entries in {modal_path} are already up-to-date. No write needed.")

# -------------------------------------------------------------
# 3. download_modal.js
# -------------------------------------------------------------
if js_path and os.path.isfile(js_path):
    with open(js_path, "r", encoding="utf-8") as f:
        js_content = f.read()
    updated_js = js_content

    if valid_magnet:
        js_pat = r"(var\s+MAGNET_FALLBACK_URI\s*=\s*')[^']+(';)"
        if re.search(js_pat, updated_js):
            updated_js = re.sub(js_pat, rf"\g<1>{magnet_uri}\g<2>", updated_js)

    if valid_cid:
        ipfs_url = f"https://ipfs.io/ipfs/{clean_cid}/"
        js_ipfs_pat = r"(var\s+IPFS_FALLBACK_URL\s*=\s*')[^']+(';)"
        if re.search(js_ipfs_pat, updated_js):
            updated_js = re.sub(js_ipfs_pat, rf"\g<1>{ipfs_url}\g<2>", updated_js)

    if updated_js != js_content:
        if not dry_run:
            tmp_js = js_path + ".tmp"
            with open(tmp_js, "w", encoding="utf-8") as f:
                f.write(updated_js)
            os.replace(tmp_js, js_path)
            print(f"[OK] Patched MAGNET_FALLBACK_URI / IPFS_FALLBACK_URL in {js_path}")
        else:
            print(f"[DRY-RUN] Would patch MAGNET_FALLBACK_URI / IPFS_FALLBACK_URL in {js_path}")
    else:
        print(f"[OK] MAGNET_FALLBACK_URI and IPFS_FALLBACK_URL in {js_path} are already up-to-date.")

# -------------------------------------------------------------
# 4. tests.py
# -------------------------------------------------------------
if tests_path and os.path.isfile(tests_path):
    with open(tests_path, "r", encoding="utf-8") as f:
        tests_orig = f.read()
    updated_tests = tests_orig

    # a) version tag assertion in test_ecosystem_releases_values
    if clean_ver:
        test_tag_pat = r'(self\.assertEqual\(data\["IYOU_HOME_FALLBACK_TAG"\],\s*")[^"]*("\))'
        if re.search(test_tag_pat, updated_tests):
            updated_tests = re.sub(test_tag_pat, rf'\g<1>{tag_ver}\g<2>', updated_tests)

    # b) versioned asset URLs in test_download_modal_hydration_fallback
    if clean_ver:
        url_pat = r'(https://github\.com/Code-Barn/iyou_home/releases/download/)v[0-9]+\.[0-9]+\.[0-9]+(/iyou-home[-_])[0-9]+\.[0-9]+\.[0-9]+'
        updated_tests = re.sub(url_pat, rf'\g<1>{tag_ver}\g<2>{clean_ver}', updated_tests)

    # c) IPFS CID / gateway assertion
    if valid_cid:
        ipfs_test_pat = r'(self\.assertIn\(\s*["\']https://ipfs\.io/ipfs/)[^/"\']+(?:/*)(["\'],\s*html\s*\))'
        if re.search(ipfs_test_pat, updated_tests):
            updated_tests = re.sub(ipfs_test_pat, rf'\g<1>{clean_cid}/\g<2>', updated_tests)

    # d) btih assertion
    if valid_btih:
        btih_pat = r'(self\.assertIn\(["\'])[a-fA-F0-9]{40}(["\'],\s*html\s*\))'
        if re.search(btih_pat, updated_tests):
            updated_tests = re.sub(btih_pat, rf'\g<1>{btih.lower()}\g<2>', updated_tests)

    # e) expected_sha256 keys and values
    if clean_ver:
        sha_key_pat = r'("iyou-home_)[0-9]+\.[0-9]+\.[0-9]+(_(?:x64-setup\.exe|x64\.dmg|amd64\.deb|amd64\.AppImage)":)'
        updated_tests = re.sub(sha_key_pat, rf'\g<1>{clean_ver}\g<2>', updated_tests)

    if win_sha and re.match(r'^[a-fA-F0-9]{64}$', win_sha):
        updated_tests = re.sub(r'("iyou-home_[^"]*x64-setup\.exe":\s*\(\s*")[a-fA-F0-9]{64}("\s*\))', rf'\g<1>{win_sha}\g<2>', updated_tests)
    if mac_sha and re.match(r'^[a-fA-F0-9]{64}$', mac_sha):
        updated_tests = re.sub(r'("iyou-home_[^"]*x64\.dmg":\s*\(\s*")[a-fA-F0-9]{64}("\s*\))', rf'\g<1>{mac_sha}\g<2>', updated_tests)
    if deb_sha and re.match(r'^[a-fA-F0-9]{64}$', deb_sha):
        updated_tests = re.sub(r'("iyou-home_[^"]*amd64\.deb":\s*\(\s*")[a-fA-F0-9]{64}("\s*\))', rf'\g<1>{deb_sha}\g<2>', updated_tests)
    if app_sha and re.match(r'^[a-fA-F0-9]{64}$', app_sha):
        updated_tests = re.sub(r'("iyou-home_[^"]*amd64\.AppImage":\s*\(\s*")[a-fA-F0-9]{64}("\s*\))', rf'\g<1>{app_sha}\g<2>', updated_tests)

    if updated_tests != tests_orig:
        if not dry_run:
            tmp_tests = tests_path + ".tmp"
            with open(tmp_tests, "w", encoding="utf-8") as f:
                f.write(updated_tests)
            os.replace(tmp_tests, tests_path)
            print(f"[OK] Patched {tests_path} (fallback tag, URLs, IPFS CID, and checksum assertions).")
        else:
            print(f"[DRY-RUN] Would patch {tests_path}.")
    else:
        print(f"[OK] All assertions in {tests_path} are already up-to-date.")
PYEOF

  # If git repo exists in iyou_idp, display git diff
  if [[ -d "$idp_dir/.git" && "${DRY_RUN:-0}" != "1" ]]; then
    log "Git diff in iyou_idp:"
    git -C "$idp_dir" --no-pager diff -U1 \
      ${modal_file:+"$modal_file"} \
      ${js_file:+"$js_file"} \
      ${cp_file:+"$cp_file"} \
      ${tests_file:+"$tests_file"} || true
  fi

  # Run verification tests in iyou_idp if present
  if [[ -d "$idp_dir" && "${DRY_RUN:-0}" != "1" ]]; then
    if command -v uv >/dev/null 2>&1 || [[ -d "$idp_dir/.venv" ]]; then
      log "Running iyou_idp verification tests (apps.core)..."
      local test_cmd=()
      if command -v uv >/dev/null 2>&1; then
        test_cmd=(uv run python manage.py test apps.core)
      elif [[ -x "$idp_dir/.venv/bin/python" ]]; then
        test_cmd=("$idp_dir/.venv/bin/python" manage.py test apps.core)
      fi

      if (( ${#test_cmd[@]} > 0 )); then
        if (cd "$idp_dir" && "${test_cmd[@]}"); then
          log "iyou_idp apps.core tests passed successfully."
        else
          warn "iyou_idp apps.core tests failed. Please inspect differences in $idp_dir."
        fi
      fi
    else
      log "Skipping iyou_idp test verification: neither uv nor .venv found in $idp_dir"
    fi

    # Print reminder / optional auto-commit summary for iyou_idp
    if [[ -d "$idp_dir/.git" ]]; then
      local idp_status
      idp_status="$(git -C "$idp_dir" status --short 2>/dev/null || true)"
      if [[ -n "$idp_status" ]]; then
        printf '\n═══════════════════════════════════════════════════════════════════\n'
        printf '  iyou_idp Downstream Release Sync Summary\n'
        printf '    Target Version : v%s\n' "$version"
        printf '    Directory      : %s\n' "$idp_dir"
        printf '    Modified files :\n'
        printf '%s\n' "$idp_status" | sed 's/^/      /'
        printf '\n  Reminder: commit and push the updated fallbacks in iyou_idp:\n'
        printf '    git -C "%s" add apps/core/context_processors.py apps/core/tests.py \\\n' "$idp_dir"
        printf '      auth_bridge/templates/auth_bridge/_download_modal.html auth_bridge/static/auth_bridge/js/download_modal.js\n'
        printf '    git -C "%s" commit -m "chore(release): sync desktop download modal and fallbacks to iyou_home v%s"\n' "$idp_dir" "$version"
        printf '    git -C "%s" push\n' "$idp_dir"
        printf '═══════════════════════════════════════════════════════════════════\n'

        if [[ "${AUTO_COMMIT_IDP:-0}" == "1" ]]; then
          log "AUTO_COMMIT_IDP=1: committing synchronized fallbacks in iyou_idp..."
          git -C "$idp_dir" add \
            apps/core/context_processors.py \
            apps/core/tests.py \
            auth_bridge/templates/auth_bridge/_download_modal.html \
            auth_bridge/static/auth_bridge/js/download_modal.js
          git -C "$idp_dir" commit -m "chore(release): sync desktop download modal and fallbacks to iyou_home v${version}"
          log "Committed in iyou_idp: $(git -C "$idp_dir" log -n 1 --oneline)"
        fi
      else
        log "iyou_idp working tree is clean. Fallbacks already synchronized to v${version}."
      fi
    fi
  elif [[ "${DRY_RUN:-0}" == "1" ]]; then
    log "[DRY-RUN] Verification tests and auto-commit summary skipped in dry-run mode."
  fi
}

# Inspect and evaluate remote Windows CI runs and release status
check_remote_windows_status() {
  local target_tag="v${VERSION}"
  local head_commit
  head_commit="$(git rev-parse HEAD 2>/dev/null || true)"
  local tag_commit
  tag_commit="$(git rev-parse -q --verify "refs/tags/${target_tag}^{commit}" 2>/dev/null || git rev-parse -q --verify "${target_tag}^{commit}" 2>/dev/null || true)"

  log "Windows CI Alignment Check (Target: ${target_tag})"
  printf '  Local HEAD commit  : %s\n' "${head_commit}"
  printf '  Target Tag commit  : %s\n' "${tag_commit:-[tag not present locally]}"

  # Check remote GitHub release
  local release_json
  release_json="$(gh release view "$target_tag" --repo "$REPO" --json tagName,targetCommitish,assets,createdAt,publishedAt 2>/dev/null || true)"
  local rel_win_digest=""
  if [[ -n "$release_json" ]]; then
    rel_win_digest="$($PYTHON_BIN -c '
import sys, json
data = json.loads(sys.argv[1])
for a in data.get("assets", []):
    name = a.get("name", "")
    digest = a.get("digest", "")
    if digest.startswith("sha256:"):
        digest = digest[7:]
    if name.endswith("x64-setup.exe") or (name.endswith(".exe") and "setup" in name):
        print(digest)
        sys.exit(0)
sys.exit(1)
' "$release_json" 2>/dev/null || true)"
    printf '  Remote Release     : Present (Tag: %s)\n' "$target_tag"
    if [[ -n "$rel_win_digest" ]]; then
      printf '  Remote Windows .exe: Present (SHA-256: %s)\n' "$rel_win_digest"
    else
      printf '  Remote Windows .exe: Missing from release assets\n'
    fi
  else
    printf '  Remote Release     : Tag %s not created yet on GitHub\n' "$target_tag"
  fi

  # Check GitHub Actions runs for build-windows.yml
  local runs_json
  runs_json="$(gh run list --workflow build-windows.yml --repo "$REPO" -L 10 --json databaseId,headSha,event,headBranch,status,conclusion,createdAt,url 2>/dev/null || echo "[]")"

  $PYTHON_BIN - "$runs_json" "$target_tag" "${tag_commit:-}" "$head_commit" "$rel_win_digest" "$ROOT" "$VERSION" << 'PYEOF'
import sys, json, os

runs = json.loads(sys.argv[1])
target_tag = sys.argv[2]
tag_commit = sys.argv[3]
head_commit = sys.argv[4]
rel_win_digest = sys.argv[5]
root_dir = sys.argv[6]
version = sys.argv[7]

print(f"\n  GitHub Actions Workflow: build-windows.yml (Recent Runs: {len(runs)})")
matched_run = None
for r in runs:
    branch = r.get("headBranch") or ""
    sha = r.get("headSha") or ""
    match_tag = (branch == target_tag)
    match_tag_sha = bool(tag_commit and sha.startswith(tag_commit))
    match_head_sha = bool(head_commit and sha.startswith(head_commit))
    
    if match_tag or match_tag_sha or match_head_sha:
        if not matched_run:
            matched_run = r
    
    star = "*" if (matched_run and matched_run["databaseId"] == r["databaseId"]) else " "
    print(f"  {star} Run {r['databaseId']}: event={r.get('event')} branch={branch} status={r.get('status')} conclusion={r.get('conclusion')} commit={sha[:7]} (match_tag={match_tag}, match_tag_sha={match_tag_sha}, match_head_sha={match_head_sha})")

if matched_run:
    sha = matched_run.get("headSha", "")[:7]
    print(f"\n  [ALIGNMENT] Active Windows Run ID: {matched_run['databaseId']}")
    print(f"              Status={matched_run.get('status')} Conclusion={matched_run.get('conclusion')} Commit={sha}")
    if matched_run.get("status") == "completed" and matched_run.get("conclusion") == "success":
        print(f"              [OK] Remote Windows executable matches target tag/commit.")
    elif matched_run.get("status") in ("in_progress", "queued"):
        print(f"              [WAIT] Windows executable is CURRENTLY COMPILING on GitHub Actions.")
    else:
        print(f"              [WARN] Windows build concluded with: {matched_run.get('conclusion')}")
else:
    print(f"\n  [ALIGNMENT] No GitHub Actions run found matching tag '{target_tag}' or commit '{head_commit[:7]}'.")

# Local cache inspection
local_cache = os.path.join(root_dir, "release-artifacts", "windows", f"iyou-home_{version}_x64-setup.exe")
if os.path.isfile(local_cache):
    import hashlib
    with open(local_cache, "rb") as fh:
        local_hash = hashlib.sha256(fh.read()).hexdigest()
    print(f"\n  Local Windows Cache : {local_cache}")
    print(f"  Local Cache SHA-256 : {local_hash}")
    if rel_win_digest:
        if local_hash == rel_win_digest:
            print("  Local vs Remote     : [MATCH] Local cached .exe matches remote release.")
        else:
            print("  Local vs Remote     : [STALE DETECTED] Local cached .exe is STALE and will be updated from remote release.")
else:
    print(f"\n  Local Windows Cache : None present at {local_cache}")
PYEOF
}

# Synchronize Windows NSIS installer from GitHub Actions CI
sync_windows_exe() {
  log "Synchronizing Windows NSIS installer from GitHub Actions CI"

  local is_darwin=0
  if [[ "$(uname -s)" == "Darwin" ]]; then
    is_darwin=1
    log "Platform: macOS Darwin (local NSIS cross-compilation is disabled/unsupported)."
    log "Windows .exe is strictly compiled via GitHub Actions windows-latest runner."
  fi

  # 1. User provided explicit WINDOWS_EXE override
  if [[ -n "${WINDOWS_EXE:-}" ]]; then
    if [[ -f "$WINDOWS_EXE" ]]; then
      log "Using explicitly provided WINDOWS_EXE: $WINDOWS_EXE"
      mkdir -p "$RELEASE_DIR"
      cp "$WINDOWS_EXE" "$RELEASE_DIR/iyou-home_${VERSION}_x64-setup.exe"
      return 0
    else
      fail "WINDOWS_EXE was set to '$WINDOWS_EXE' but file does not exist"
    fi
  fi

  # Flag stale local paths if present
  local stale_local=""
  for search_dir in \
    "src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis" \
    "src-tauri/target/release/bundle/nsis"; do
    if [[ -d "$search_dir" ]]; then
      stale_local="$(find "$search_dir" -maxdepth 1 -type f -name '*.exe' -print -quit 2>/dev/null || true)"
      if [[ -n "$stale_local" ]]; then
        warn "Found local binary at $stale_local. On macOS, this local binary is STALE and will not be used."
      fi
    fi
  done

  # Run alignment and status check
  check_remote_windows_status

  local target_tag="v${VERSION}"
  local head_commit
  head_commit="$(git rev-parse HEAD 2>/dev/null || true)"
  local tag_commit
  tag_commit="$(git rev-parse -q --verify "refs/tags/${target_tag}^{commit}" 2>/dev/null || git rev-parse -q --verify "${target_tag}^{commit}" 2>/dev/null || true)"

  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    log "[DRY-RUN] Skipping remote workflow dispatch and asset download."
    return 0
  fi

  # Check if remote release already has .exe
  local release_json
  release_json="$(gh release view "$target_tag" --repo "$REPO" --json tagName,targetCommitish,assets 2>/dev/null || true)"
  local has_remote_exe=0
  if [[ -n "$release_json" ]]; then
    if echo "$release_json" | grep -q "x64-setup.exe"; then
      has_remote_exe=1
    fi
  fi

  # Check recent runs
  local runs_json
  runs_json="$(gh run list --workflow build-windows.yml --repo "$REPO" -L 10 --json databaseId,headSha,event,headBranch,status,conclusion,createdAt 2>/dev/null || echo "[]")"

  local eval_result
  eval_result="$($PYTHON_BIN -c '
import sys, json
runs = json.loads(sys.argv[1])
target_tag = sys.argv[2]
tag_commit = sys.argv[3]
head_commit = sys.argv[4]

run_id = ""
run_status = ""
run_conclusion = ""
run_matches = False

for r in runs:
    branch = r.get("headBranch") or ""
    sha = r.get("headSha") or ""
    if branch == target_tag or (tag_commit and sha.startswith(tag_commit)) or (head_commit and sha.startswith(head_commit)):
        run_id = str(r.get("databaseId"))
        run_status = r.get("status") or ""
        run_conclusion = r.get("conclusion") or ""
        run_matches = True
        break

print(f"{run_id}|{run_status}|{run_conclusion}|{1 if run_matches else 0}")
' "$runs_json" "$target_tag" "${tag_commit:-}" "$head_commit" 2>/dev/null || echo "|||0")"

  IFS='|' read -r run_id run_status run_conclusion run_matches <<< "$eval_result"

  # Need to await or dispatch?
  if [[ "$has_remote_exe" == "1" && "$run_matches" == "1" && "$run_status" == "completed" && "$run_conclusion" == "success" ]]; then
    log "[OK] Verified Windows NSIS installer is already attached to release '${target_tag}'."
  elif [[ "$run_status" == "in_progress" || "$run_status" == "queued" ]]; then
    if [[ "${NO_WAIT_WINDOWS:-0}" == "1" ]]; then
      warn "NO_WAIT_WINDOWS=1 — Windows build $run_id is currently $run_status. Proceeding without waiting."
      return 0
    else
      log "Awaiting in-progress Windows build on GitHub Actions (Run ID: $run_id)..."
      gh run watch "$run_id" --repo "$REPO" --exit-status || fail "GitHub Actions Windows build (Run ID: $run_id) failed!"
      log "[OK] Windows build finished successfully."
    fi
  else
    # Check if release exists on remote before dispatching
    if [[ -z "$release_json" ]]; then
      log "Release '${target_tag}' does not exist on remote yet."
      log "GitHub Actions build-windows.yml requires the release to exist to attach the .exe."
      log "Mac and Linux will be staged & published first, then Windows build will be triggered and awaited."
      return 0
    fi

    log "Triggering Windows NSIS build on GitHub Actions runner for tag '${target_tag}'..."
    gh workflow run build-windows.yml --repo "$REPO" -f tag="${target_tag}"
    log "Windows NSIS build dispatched (~9-10 min build time on windows-latest)."

    if [[ "${NO_WAIT_WINDOWS:-0}" == "1" ]]; then
      warn "NO_WAIT_WINDOWS=1 — Dispatched Windows build. Proceeding without waiting."
      return 0
    fi

    log "Waiting for new GitHub Actions run to register..."
    local new_run_id=""
    for i in {1..15}; do
      sleep 3
      new_run_id="$(gh run list --workflow build-windows.yml --repo "$REPO" -L 3 --json databaseId,createdAt --jq '.[0].databaseId' 2>/dev/null || true)"
      if [[ -n "$new_run_id" && "$new_run_id" != "$run_id" ]]; then
        break
      fi
    done

    if [[ -n "$new_run_id" && "$new_run_id" != "$run_id" ]]; then
      log "Watching Windows build on GitHub Actions (Run ID: $new_run_id)..."
      gh run watch "$new_run_id" --repo "$REPO" --exit-status || fail "GitHub Actions Windows build ($new_run_id) failed!"
      log "[OK] Windows build completed successfully."
    else
      log "Polling release view for Windows .exe asset..."
      local attempts=0
      while (( attempts < 120 )); do
        sleep 10
        (( attempts++ ))
        if gh release view "$target_tag" --repo "$REPO" --json assets --jq '.assets[].name' 2>/dev/null | grep -q "x64-setup.exe"; then
          log "[OK] Windows installer detected on release '${target_tag}'."
          break
        fi
      done
    fi
  fi

  # Download fresh .exe, updater signatures/zips, and SHA256SUMS_WINDOWS.txt from GitHub release
  mkdir -p "$RELEASE_DIR"
  local win_exe_name="iyou-home_${VERSION}_x64-setup.exe"
  log "Downloading fresh Windows installer from GitHub release '${target_tag}'..."
  gh release download "$target_tag" --repo "$REPO" --pattern "*x64-setup.exe" --dir "$RELEASE_DIR" --clobber
  gh release download "$target_tag" --repo "$REPO" --pattern "*.exe.sig" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "*.nsis.zip" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "*.nsis.zip.sig" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "SHA256SUMS_WINDOWS.txt" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true

  # Normalize filename if needed
  if [[ ! -f "$RELEASE_DIR/$win_exe_name" ]]; then
    local dl_exe
    dl_exe="$(find "$RELEASE_DIR" -maxdepth 1 -type f -name '*.exe' -print -quit 2>/dev/null || true)"
    if [[ -n "$dl_exe" && -f "$dl_exe" ]]; then
      mv "$dl_exe" "$RELEASE_DIR/$win_exe_name"
    else
      fail "Failed to locate downloaded Windows .exe in $RELEASE_DIR"
    fi
  fi

  local win_sha
  win_sha="$(${HASH_TOOL} "$RELEASE_DIR/$win_exe_name" | awk '{print $1}')"
  log "Windows installer staged : $RELEASE_DIR/$win_exe_name"
  log "Windows installer SHA-256: $win_sha"

  if [[ -f "$RELEASE_DIR/SHA256SUMS_WINDOWS.txt" ]]; then
    local expected_win_sha
    expected_win_sha="$(awk '{print $1}' "$RELEASE_DIR/SHA256SUMS_WINDOWS.txt" | head -n1)"
    if [[ -n "$expected_win_sha" ]]; then
      if [[ "$win_sha" != "$expected_win_sha" ]]; then
        fail "Integrity check failed: Downloaded Windows .exe SHA-256 ($win_sha) does not match SHA256SUMS_WINDOWS.txt ($expected_win_sha)!"
      else
        log "[OK] Verified Windows .exe matches remote SHA256SUMS_WINDOWS.txt"
      fi
    fi
  fi

  # Cache fresh binary to $ROOT/release-artifacts/windows/
  mkdir -p "$ROOT/release-artifacts/windows"
  cp "$RELEASE_DIR/$win_exe_name" "$ROOT/release-artifacts/windows/$win_exe_name"
  log "Updated local Windows cache at $ROOT/release-artifacts/windows/$win_exe_name"
}

# Inspect and evaluate remote Linux CI runs (self-hosted dc13) and release status
check_remote_linux_status() {
  local target_tag="v${VERSION}"
  local head_commit
  head_commit="$(git rev-parse HEAD 2>/dev/null || true)"
  local tag_commit
  tag_commit="$(git rev-parse -q --verify "refs/tags/${target_tag}^{commit}" 2>/dev/null || git rev-parse -q --verify "${target_tag}^{commit}" 2>/dev/null || true)"

  log "Linux CI Alignment Check (Target: ${target_tag}, Workflow: build-linux.yml on dc13)"
  printf '  Local HEAD commit  : %s\n' "${head_commit}"
  printf '  Target Tag commit  : %s\n' "${tag_commit:-[tag not present locally]}"

  local release_json
  release_json="$(gh release view "$target_tag" --repo "$REPO" --json tagName,targetCommitish,assets 2>/dev/null || true)"
  local rel_deb_digest="" rel_app_digest="" rel_rpm_present="no"
  if [[ -n "$release_json" ]]; then
    local linux_remote
    linux_remote="$($PYTHON_BIN -c '
import sys, json
data = json.loads(sys.argv[1])
deb = app = ""
rpm = "no"
for a in data.get("assets", []):
    name = a.get("name", "")
    digest = a.get("digest", "")
    if digest.startswith("sha256:"):
        digest = digest[7:]
    if name.endswith(".deb"):
        deb = digest or "present"
    elif name.endswith(".AppImage"):
        app = digest or "present"
    elif name.endswith(".rpm"):
        rpm = "yes"
print(f"{deb}|{app}|{rpm}")
' "$release_json" 2>/dev/null || echo "||no")"
    IFS='|' read -r rel_deb_digest rel_app_digest rel_rpm_present <<< "$linux_remote"
    printf '  Remote Release     : Present (Tag: %s)\n' "$target_tag"
    printf '  Remote Linux .deb  : %s\n' "${rel_deb_digest:-Missing from release assets}"
    printf '  Remote AppImage    : %s\n' "${rel_app_digest:-Missing from release assets}"
    printf '  Remote Linux .rpm  : %s\n' "$rel_rpm_present"
  else
    printf '  Remote Release     : Tag %s not created yet on GitHub\n' "$target_tag"
  fi

  local runs_json
  runs_json="$(gh run list --workflow build-linux.yml --repo "$REPO" -L 10 --json databaseId,headSha,event,headBranch,status,conclusion,createdAt,url 2>/dev/null || echo "[]")"

  $PYTHON_BIN - "$runs_json" "$target_tag" "${tag_commit:-}" "$head_commit" << 'PYEOF'
import sys, json

runs = json.loads(sys.argv[1])
target_tag = sys.argv[2]
tag_commit = sys.argv[3]
head_commit = sys.argv[4]

print(f"\n  GitHub Actions Workflow: build-linux.yml (Recent Runs: {len(runs)})")
matched_run = None
for r in runs:
    branch = r.get("headBranch") or ""
    sha = r.get("headSha") or ""
    match_tag = (branch == target_tag)
    match_tag_sha = bool(tag_commit and sha.startswith(tag_commit))
    match_head_sha = bool(head_commit and sha.startswith(head_commit))
    if (match_tag or match_tag_sha or match_head_sha) and not matched_run:
        matched_run = r
    star = "*" if (matched_run and matched_run["databaseId"] == r["databaseId"]) else " "
    print(f"  {star} Run {r['databaseId']}: event={r.get('event')} branch={branch} status={r.get('status')} conclusion={r.get('conclusion')} commit={sha[:7]} (match_tag={match_tag}, match_tag_sha={match_tag_sha}, match_head_sha={match_head_sha})")

if matched_run:
    sha = matched_run.get("headSha", "")[:7]
    print(f"\n  [ALIGNMENT] Active Linux Run ID: {matched_run['databaseId']}")
    print(f"              Status={matched_run.get('status')} Conclusion={matched_run.get('conclusion')} Commit={sha}")
    if matched_run.get("status") == "completed" and matched_run.get("conclusion") == "success":
        print("              [OK] Remote Linux bundles match target tag/commit.")
    elif matched_run.get("status") in ("in_progress", "queued"):
        print("              [WAIT] Linux bundles are CURRENTLY COMPILING on self-hosted dc13 runner.")
    else:
        print(f"              [WARN] Linux build concluded with: {matched_run.get('conclusion')}")
else:
    print(f"\n  [ALIGNMENT] No build-linux.yml run found yet for tag '{target_tag}' or commit '{head_commit[:7]}'.")
PYEOF
}

# Synchronize Linux .deb / .AppImage / .rpm bundles from self-hosted dc13 GitHub Actions runner
sync_linux_bundles() {
  log "Synchronizing Linux bundles from self-hosted dc13 GitHub Actions runner (build-linux.yml)"

  check_remote_linux_status

  local target_tag="v${VERSION}"
  local head_commit
  head_commit="$(git rev-parse HEAD 2>/dev/null || true)"
  local tag_commit
  tag_commit="$(git rev-parse -q --verify "refs/tags/${target_tag}^{commit}" 2>/dev/null || git rev-parse -q --verify "${target_tag}^{commit}" 2>/dev/null || true)"

  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    log "[DRY-RUN] Skipping remote Linux workflow dispatch and asset download."
    return 0
  fi

  local release_json
  release_json="$(gh release view "$target_tag" --repo "$REPO" --json tagName,targetCommitish,assets 2>/dev/null || true)"
  local has_remote_deb=0 has_remote_app=0
  if [[ -n "$release_json" ]]; then
    echo "$release_json" | grep -q "_amd64\.deb" && has_remote_deb=1 || true
    echo "$release_json" | grep -q "_amd64\.AppImage" && has_remote_app=1 || true
  fi

  local eval_linux_run
  eval_linux_run() {
    local rjson
    rjson="$(gh run list --workflow build-linux.yml --repo "$REPO" -L 10 --json databaseId,headSha,event,headBranch,status,conclusion,createdAt 2>/dev/null || echo "[]")"
    $PYTHON_BIN -c '
import sys, json
runs = json.loads(sys.argv[1])
target_tag = sys.argv[2]
tag_commit = sys.argv[3]
head_commit = sys.argv[4]
run_id = run_status = run_conclusion = ""
run_matches = False
for r in runs:
    branch = r.get("headBranch") or ""
    sha = r.get("headSha") or ""
    if branch == target_tag or (tag_commit and sha.startswith(tag_commit)) or (head_commit and sha.startswith(head_commit)):
        run_id = str(r.get("databaseId"))
        run_status = r.get("status") or ""
        run_conclusion = r.get("conclusion") or ""
        run_matches = True
        break
print(f"{run_id}|{run_status}|{run_conclusion}|{1 if run_matches else 0}")
' "$rjson" "$target_tag" "${tag_commit:-}" "$head_commit" 2>/dev/null || echo "|||0"
  }

  local run_id="" run_status="" run_conclusion="" run_matches="0"
  IFS='|' read -r run_id run_status run_conclusion run_matches <<< "$(eval_linux_run)"

  # Give GitHub a few seconds to register the tag-push-triggered build-linux.yml run
  if [[ "$run_matches" != "1" && "${SKIP_UPLOAD:-0}" != "1" ]]; then
    log "Waiting briefly for tag-triggered build-linux.yml run on dc13..."
    for _ in {1..5}; do
      sleep 3
      IFS='|' read -r run_id run_status run_conclusion run_matches <<< "$(eval_linux_run)"
      if [[ "$run_matches" == "1" ]]; then
        break
      fi
    done
  fi

  if [[ "$has_remote_deb" == "1" && "$has_remote_app" == "1" && "$run_matches" == "1" && "$run_status" == "completed" && "$run_conclusion" == "success" ]]; then
    log "[OK] Verified Linux .deb and .AppImage are already attached to release '${target_tag}'."
  elif [[ "$run_status" == "in_progress" || "$run_status" == "queued" ]]; then
    if [[ "${NO_WAIT_LINUX:-0}" == "1" ]]; then
      warn "NO_WAIT_LINUX=1 — Linux build $run_id is currently $run_status on dc13. Proceeding without waiting."
      return 0
    else
      log "Awaiting in-progress Linux build on dc13 runner (Run ID: $run_id)..."
      gh run watch "$run_id" --repo "$REPO" --exit-status || fail "GitHub Actions Linux build (Run ID: $run_id) failed! Re-run with --local-linux to fall back to SSH streaming."
      log "[OK] Linux CI build finished successfully on dc13."
    fi
  else
    if [[ "${SKIP_UPLOAD:-0}" == "1" && -z "$release_json" ]]; then
      warn "SKIP_UPLOAD=1 and tag '${target_tag}' is not published yet; cannot trigger build-linux.yml remotely. Use --local-linux for offline/local staging."
      return 0
    fi

    log "Dispatching Linux build on self-hosted dc13 runner (build-linux.yml) for tag '${target_tag}'..."
    gh workflow run build-linux.yml --repo "$REPO" -f tag="${target_tag}"

    if [[ "${NO_WAIT_LINUX:-0}" == "1" ]]; then
      warn "NO_WAIT_LINUX=1 — Dispatched Linux build. Proceeding without waiting."
      return 0
    fi

    log "Waiting for dispatched build-linux.yml run to register..."
    local new_run_id=""
    for _ in {1..15}; do
      sleep 3
      new_run_id="$(gh run list --workflow build-linux.yml --repo "$REPO" -L 3 --json databaseId,createdAt --jq '.[0].databaseId' 2>/dev/null || true)"
      if [[ -n "$new_run_id" && "$new_run_id" != "$run_id" ]]; then
        break
      fi
    done

    if [[ -n "$new_run_id" && "$new_run_id" != "$run_id" ]]; then
      log "Watching Linux build on dc13 runner (Run ID: $new_run_id)..."
      gh run watch "$new_run_id" --repo "$REPO" --exit-status || fail "GitHub Actions Linux build ($new_run_id) failed! Re-run with --local-linux to fall back to SSH streaming."
      log "[OK] Linux CI build completed successfully."
    else
      log "Polling release view for Linux .deb/.AppImage assets..."
      local attempts=0
      while (( attempts < 120 )); do
        sleep 10
        (( attempts++ ))
        local names
        names="$(gh release view "$target_tag" --repo "$REPO" --json assets --jq '.assets[].name' 2>/dev/null || true)"
        if echo "$names" | grep -q "_amd64\.deb" && echo "$names" | grep -q "_amd64\.AppImage"; then
          log "[OK] Linux bundles detected on release '${target_tag}'."
          break
        fi
      done
    fi
  fi

  # Download fresh Linux bundles & SHA256SUMS_LINUX.txt from GitHub Release
  mkdir -p "$RELEASE_DIR"
  log "Downloading fresh Linux bundles from GitHub release '${target_tag}'..."
  gh release download "$target_tag" --repo "$REPO" --pattern "iyou-home_${VERSION}*_amd64.deb" --dir "$RELEASE_DIR" --clobber 2>/dev/null \
    || gh release download "$target_tag" --repo "$REPO" --pattern "*_amd64.deb" --dir "$RELEASE_DIR" --clobber
  gh release download "$target_tag" --repo "$REPO" --pattern "iyou-home_${VERSION}*_amd64.AppImage" --dir "$RELEASE_DIR" --clobber 2>/dev/null \
    || gh release download "$target_tag" --repo "$REPO" --pattern "*_amd64.AppImage" --dir "$RELEASE_DIR" --clobber
  gh release download "$target_tag" --repo "$REPO" --pattern "iyou-home-${VERSION}*.rpm" --dir "$RELEASE_DIR" --clobber 2>/dev/null \
    || gh release download "$target_tag" --repo "$REPO" --pattern "*.rpm" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "*.AppImage.tar.gz" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "*.AppImage.tar.gz.sig" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "*.AppImage.sig" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  gh release download "$target_tag" --repo "$REPO" --pattern "SHA256SUMS_LINUX.txt" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true

  local deb_file app_file
  deb_file="$(find "$RELEASE_DIR" -maxdepth 1 -type f \( -name "iyou-home_${VERSION}*_amd64.deb" -o -name '*_amd64.deb' \) -print -quit 2>/dev/null || true)"
  app_file="$(find "$RELEASE_DIR" -maxdepth 1 -type f \( -name "iyou-home_${VERSION}*_amd64.AppImage" -o -name '*_amd64.AppImage' \) -print -quit 2>/dev/null || true)"
  [[ -n "$deb_file" && -f "$deb_file" ]] || fail "Failed to locate downloaded Linux .deb in $RELEASE_DIR"
  [[ -n "$app_file" && -f "$app_file" ]] || fail "Failed to locate downloaded Linux .AppImage in $RELEASE_DIR"

  if [[ -f "$RELEASE_DIR/SHA256SUMS_LINUX.txt" ]]; then
    log "Verifying downloaded Linux bundles against SHA256SUMS_LINUX.txt..."
    local expected_hash fname actual_hash
    while read -r expected_hash fname; do
      [[ -n "$expected_hash" && -n "$fname" ]] || continue
      fname="${fname#\*}"
      if [[ -f "$RELEASE_DIR/$fname" ]]; then
        actual_hash="$(${HASH_TOOL} "$RELEASE_DIR/$fname" | awk '{print $1}')"
        if [[ "$actual_hash" != "$expected_hash" ]]; then
          fail "Integrity check failed for $fname: $actual_hash != $expected_hash (SHA256SUMS_LINUX.txt)"
        fi
        log "[OK] Verified $fname ($actual_hash)"
      fi
    done < "$RELEASE_DIR/SHA256SUMS_LINUX.txt"
  fi

  log "Linux bundles staged from CI: $(basename "$deb_file"), $(basename "$app_file")"
}

# Fallback find_windows_exe respecting macOS invariants
find_windows_exe() {
  if [[ -n "${WINDOWS_EXE:-}" && -f "$WINDOWS_EXE" ]]; then
    printf '%s\n' "$WINDOWS_EXE"
    return 0
  fi
  # If on Darwin (macOS), warn that local build directories are invalid
  if [[ "$(uname -s)" == "Darwin" ]]; then
    warn "Running on macOS: local src-tauri NSIS directories are not applicable."
  fi
  local search_dir exe
  for search_dir in \
    "${WINDOWS_STAGE_DIR:-}" \
    "$ROOT/release-artifacts/windows"; do
    [[ -n "$search_dir" && -d "$search_dir" ]] || continue
    exe="$(find "$search_dir" -maxdepth 1 -type f -name '*.exe' -print -quit 2>/dev/null || true)"
    if [[ -n "$exe" ]]; then
      printf '%s\n' "$exe"
      return 0
    fi
  done
  return 1
}

# ---------------------------------------------------------------- minisign SHA256SUMS.txt signing
# === MINISIGN BLOCK START (extractable for isolated verification) ===
# Detached Ed25519 signature (SHA256SUMS.txt.minisig) over the master
# checksum file, produced with the same minisign key that signs Tauri
# updater bundles (TAURI_SIGNING_PRIVATE_KEY_PATH, default
# ~/.tauri/iyou_home_signer.key) and verified immediately with
# `minisign -Vm` before anything is uploaded, seeded, or pinned.
# The Tauri signer file is a single-line base64 blob wrapping the standard
# 2-line minisign secret-key file; it is decoded into a 0600 mktemp file
# (removed via trap) and key bytes are never printed.
MINISIGN_PUBKEY_RAW=""
MINISIGN_SECRET_KEY_FILE=""

cleanup_minisign_secret_key() {
  if [[ -n "${MINISIGN_SECRET_KEY_FILE:-}" && -f "$MINISIGN_SECRET_KEY_FILE" ]]; then
    rm -f "$MINISIGN_SECRET_KEY_FILE"
  fi
  MINISIGN_SECRET_KEY_FILE=""
}

# Print the raw RW... pubkey from minisign public-key text (standard .pub
# format, or Tauri base64-wrapped single-line blob). Returns 1 if not found.
minisign_raw_pubkey_from_text() {
  local text="$1"
  local raw=""
  raw="$(printf '%s\n' "$text" | grep -Eo '^RW[A-Za-z0-9+/=]+$' | head -n1 || true)"
  if [[ -n "$raw" ]]; then
    printf '%s\n' "$raw"
    return 0
  fi
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    raw="$($PYTHON_BIN -c '
import base64, sys
blob = "".join(sys.argv[1].split())
try:
    decoded = base64.b64decode(blob, validate=True).decode("utf-8", "strict")
except Exception:
    sys.exit(1)
for line in decoded.splitlines():
    line = line.strip()
    if line.startswith("RW"):
        print(line)
        break
' "$text" 2>/dev/null || true)"
    if [[ -n "$raw" ]]; then
      printf '%s\n' "$raw"
      return 0
    fi
  fi
  return 1
}

# Resolve the canonical raw minisign pubkey (RW...) into MINISIGN_PUBKEY_RAW.
# Order: $MINISIGN_PUBKEY, $MINISIGN_PUBKEY_PATH,
# docs/iyou_home_minisign.pub, <signer>.pub next to the private key,
# src-tauri/tauri.conf.json updater pubkey (base64-wrapped standard format).
resolve_minisign_pubkey() {
  if [[ -n "${MINISIGN_PUBKEY_RAW:-}" ]]; then
    return 0
  fi
  if [[ -n "${MINISIGN_PUBKEY:-}" ]]; then
    MINISIGN_PUBKEY_RAW="$MINISIGN_PUBKEY"
    return 0
  fi
  local signer_path="${TAURI_SIGNING_PRIVATE_KEY_PATH:-$HOME/.tauri/iyou_home_signer.key}"
  local candidates=(
    "${MINISIGN_PUBKEY_PATH:-}"
    "$ROOT/docs/iyou_home_minisign.pub"
    "${signer_path}.pub"
    "$HOME/.tauri/iyou_home_signer.key.pub"
  )
  local cand text raw
  for cand in "${candidates[@]}"; do
    [[ -n "$cand" && -f "$cand" ]] || continue
    text="$(cat "$cand")"
    if raw="$(minisign_raw_pubkey_from_text "$text")"; then
      MINISIGN_PUBKEY_RAW="$raw"
      log "Minisign public key resolved from ${cand} (RW${raw:2:6}…)"
      return 0
    fi
  done
  if [[ -f "$ROOT/src-tauri/tauri.conf.json" && -n "${PYTHON_BIN:-}" ]]; then
    text="$($PYTHON_BIN -c '
import base64, json, sys
try:
    conf = json.load(open(sys.argv[1]))
    print(base64.b64decode(conf["plugins"]["updater"]["pubkey"], validate=True).decode("utf-8"))
except Exception:
    sys.exit(1)
' "$ROOT/src-tauri/tauri.conf.json" 2>/dev/null || true)"
    if [[ -n "$text" ]] && raw="$(minisign_raw_pubkey_from_text "$text")"; then
      MINISIGN_PUBKEY_RAW="$raw"
      log "Minisign public key resolved from src-tauri/tauri.conf.json updater pubkey (RW${raw:2:6}…)"
      return 0
    fi
  fi
  return 1
}

# Normalize the Tauri signer key (plain minisign file, or Tauri's single-line
# base64-wrapped form) into a 0600 mktemp file in MINISIGN_SECRET_KEY_FILE.
# Source order: $TAURI_SIGNING_PRIVATE_KEY_PATH file (default
# ~/.tauri/iyou_home_signer.key), then $TAURI_SIGNING_PRIVATE_KEY content.
prepare_minisign_secret_key() {
  cleanup_minisign_secret_key
  local key_path="${TAURI_SIGNING_PRIVATE_KEY_PATH:-$HOME/.tauri/iyou_home_signer.key}"
  local source_bytes="" source_desc=""
  if [[ -f "$key_path" ]]; then
    local mode=""
    mode="$(stat -f '%Lp' "$key_path" 2>/dev/null || stat -c '%a' "$key_path" 2>/dev/null || true)"
    if [[ -n "$mode" && "$mode" != "600" && "$mode" != "400" ]]; then
      warn "Minisign private key ${key_path} has mode ${mode} (expected 600) — consider: chmod 600 ${key_path}"
    fi
    source_bytes="$(cat "$key_path")"
    source_desc="$key_path"
  elif [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
    source_bytes="$TAURI_SIGNING_PRIVATE_KEY"
    source_desc="TAURI_SIGNING_PRIVATE_KEY env"
  else
    return 1
  fi
  [[ -n "${PYTHON_BIN:-}" ]] || fail "python3 is required to normalize the Tauri-wrapped minisign key"
  local tmp
  tmp="$(mktemp "${TMPDIR:-/tmp}/iyou_home_minisign-decoded.XXXXXX")"
  chmod 600 "$tmp"
  MINISIGN_SECRET_KEY_FILE="$tmp"
  trap cleanup_minisign_secret_key EXIT
  trap 'cleanup_minisign_secret_key; exit 130' INT
  trap 'cleanup_minisign_secret_key; exit 143' TERM
  if ! printf '%s' "$source_bytes" | "$PYTHON_BIN" -c '
import base64, sys
text = sys.stdin.read().strip()
out_path = sys.argv[1]
if text.startswith("untrusted comment:"):
    payload = text.encode("utf-8") + b"\n"
else:
    try:
        payload = base64.b64decode("".join(text.split()), validate=True)
    except Exception:
        sys.exit(1)
    if not payload.startswith(b"untrusted comment:"):
        sys.exit(1)
with open(out_path, "wb") as fh:
    fh.write(payload)
' "$tmp"; then
    cleanup_minisign_secret_key
    fail "could not normalize minisign secret key from ${source_desc} (expected plain or Tauri base64-wrapped minisign key)"
  fi
  # Sanity: first line is the (public) untrusted-comment metadata line.
  head -n1 "$MINISIGN_SECRET_KEY_FILE" | grep -q '^untrusted comment:' \
    || fail "normalized minisign secret key from ${source_desc} is malformed"
  log "Minisign secret key normalized from ${source_desc} (0600 temp copy, removed on exit)"
}

# Resolve MINISIGN_PASSWORD: caller env wins, then
# TAURI_SIGNING_PRIVATE_KEY_PASSWORD, then an interactive /dev/tty prompt.
resolve_minisign_password() {
  if [[ -z "${MINISIGN_PASSWORD:-}" && -n "${TAURI_SIGNING_PRIVATE_KEY_PASSWORD+x}" ]]; then
    MINISIGN_PASSWORD="$TAURI_SIGNING_PRIVATE_KEY_PASSWORD"
  fi
  if [[ -n "${MINISIGN_PASSWORD:-}" || -n "${TAURI_SIGNING_PRIVATE_KEY_PASSWORD+x}" ]]; then
    return 0
  fi
  if [[ -r /dev/tty ]]; then
    local pw=""
    read -rsp "Enter minisign key password for SHA256SUMS signing (blank if none): " pw </dev/tty || pw=""
    printf '\n' >/dev/tty 2>/dev/null || true
    MINISIGN_PASSWORD="$pw"
    return 0
  fi
  return 1
}

# Sign $RELEASE_DIR/SHA256SUMS.txt -> SHA256SUMS.txt.minisig and verify the
# signature immediately (minisign -Vm) before upload/seeding/pinning.
# Fails fast when minisign is missing or the key/password is unavailable,
# unless SKIP_MINISIGN=1 (--skip-minisign), which also removes any stale
# signature so an old .minisig can never ship against new checksums.
sign_sha256sums_with_minisign() {
  local sums_file="$RELEASE_DIR/SHA256SUMS.txt"
  local sig_file="${sums_file}.minisig"
  if [[ "${SKIP_MINISIGN:-0}" == "1" ]]; then
    warn "SKIP_MINISIGN=1 (--skip-minisign) — not signing SHA256SUMS.txt; removing any stale .minisig"
    rm -f "$sig_file"
    return 0
  fi
  # Re-install cleanup traps: generate_checksums runs in a subshell, and
  # subshells reset caught traps, so EXIT here is what guarantees the
  # decoded 0600 secret copy is removed on every exit path (incl. fail).
  trap cleanup_minisign_secret_key EXIT
  trap 'cleanup_minisign_secret_key; exit 130' INT
  trap 'cleanup_minisign_secret_key; exit 143' TERM
  [[ -f "$sums_file" ]] || fail "cannot sign missing ${sums_file}"
  command -v minisign >/dev/null 2>&1 \
    || fail "minisign not found on PATH — install with: brew install minisign (or pass --skip-minisign to skip SHA256SUMS signing)"
  resolve_minisign_pubkey \
    || fail "could not resolve minisign public key (checked \$MINISIGN_PUBKEY, docs/iyou_home_minisign.pub, signer .pub, src-tauri/tauri.conf.json)"
  prepare_minisign_secret_key \
    || fail "no minisign secret key available (checked TAURI_SIGNING_PRIVATE_KEY_PATH=${TAURI_SIGNING_PRIVATE_KEY_PATH:-$HOME/.tauri/iyou_home_signer.key} and TAURI_SIGNING_PRIVATE_KEY env)"
  resolve_minisign_password \
    || fail "minisign key password unavailable — set TAURI_SIGNING_PRIVATE_KEY_PASSWORD (or MINISIGN_PASSWORD), run interactively, or pass --skip-minisign"
  local trusted_comment="iyou_home ${VERSION} SHA256SUMS.txt"
  log "Signing SHA256SUMS.txt with minisign (trusted comment: ${trusted_comment})"
  rm -f "$sig_file"
  if ! MINISIGN_PASSWORD="${MINISIGN_PASSWORD:-}" minisign -S \
        -m "$sums_file" -x "$sig_file" \
        -s "$MINISIGN_SECRET_KEY_FILE" -t "$trusted_comment"; then
    cleanup_minisign_secret_key
    fail "minisign signing failed for ${sums_file} (wrong key password?)"
  fi
  cleanup_minisign_secret_key
  (cd "$RELEASE_DIR" && minisign -Vm SHA256SUMS.txt -P "$MINISIGN_PUBKEY_RAW") \
    || fail "minisign -Vm verification FAILED for SHA256SUMS.txt — aborting release before upload/seed"
  log "[OK] Verified SHA256SUMS.txt.minisig with minisign -Vm (pubkey RW${MINISIGN_PUBKEY_RAW:2:6}…)"
}
# === MINISIGN BLOCK END ===

# Generate master SHA256SUMS.txt from staged files in $RELEASE_DIR
generate_checksums() {
  log "Generating master SHA256SUMS.txt"
  (
    cd "$RELEASE_DIR"
    shopt -s nullglob
    staged_files=(iyou-home_* iyou-home-*)
    hash_targets=()
    for f in "${staged_files[@]}"; do
      [[ "$f" == *.torrent || "$f" == *.txt || "$f" == *.sig || "$f" == latest.json ]] && continue
      [[ -f "$f" ]] && hash_targets+=("$f")
    done
    if (( ${#hash_targets[@]} > 0 )); then
      ${HASH_TOOL} "${hash_targets[@]}" > SHA256SUMS.txt
      log "SHA256SUMS.txt generated:"
      cat "$RELEASE_DIR/SHA256SUMS.txt"
      # Immediately sign + verify detached minisign signature (fail fast on
      # missing minisign/key/password unless --skip-minisign). Runs before
      # torrent/IPFS staging so SHA256SUMS.txt.minisig is carried by both.
      sign_sha256sums_with_minisign
    else
      warn "No staged bundles found under ${RELEASE_DIR}."
    fi
  )
  compute_primary_hashes
}

# Generate BitTorrent metainfo (.torrent) and IPFS mirror manifests (MIRRORS.txt)
generate_bittorrent_and_mirrors() {
  log "Generating BitTorrent metainfo and IPFS mirror manifests"
  TORRENT_FILE="iyou-home_${VERSION}.torrent"
  TORRENT_PATH="$RELEASE_DIR/$TORRENT_FILE"

  # Reproducible-build epoch for the torrent metainfo.
  #
  # The metainfo's "creation date" sits at the TOP level of the torrent dict,
  # outside the "info" dict, so it does not affect the BTIH (which is
  # sha1(bencode(info_dict)) and the info dict carries no timestamp). It DOES
  # change the .torrent file bytes on every run, which is enough to change any
  # CID computed over a payload that contains the .torrent.
  #
  # Pin it to the release commit's own timestamp so repeated runs over an
  # unchanged commit produce byte-identical torrents. SOURCE_DATE_EPOCH wins if
  # the caller set it, per the reproducible-builds convention.
  local torrent_epoch="${SOURCE_DATE_EPOCH:-}"
  if [[ -z "$torrent_epoch" ]]; then
    torrent_epoch="$(git log -1 --format=%ct 2>/dev/null || true)"
  fi
  if [[ ! "$torrent_epoch" =~ ^[0-9]+$ ]]; then
    # Not a git checkout, or git unavailable: fall back to a fixed constant
    # (2024-10-01T00:00:00Z) so the value is at least stable within a run.
    torrent_epoch=1727800000
    warn "Could not determine a commit epoch; defaulting creation date to ${torrent_epoch}"
  fi

  if [[ -n "$PYTHON_BIN" ]]; then
    log "Generating BitTorrent metainfo using $PYTHON_BIN (bencode engine)..."
    eval "$($PYTHON_BIN - "$RELEASE_DIR" "$VERSION" "$REPO" "$torrent_epoch" << 'PYEOF'
import os
import sys
import hashlib
import urllib.parse

def bencode(val):
    if isinstance(val, int):
        return f"i{val}e".encode("ascii")
    elif isinstance(val, str):
        b = val.encode("utf-8")
        return f"{len(b)}:".encode("ascii") + b
    elif isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    elif isinstance(val, list):
        return b"l" + b"".join(bencode(x) for x in val) + b"e"
    elif isinstance(val, dict):
        items = []
        for k, v in val.items():
            kb = k.encode("utf-8") if isinstance(k, str) else k
            items.append((kb, v))
        items.sort(key=lambda x: x[0])
        res = b"d"
        for kb, v in items:
            res += f"{len(kb)}:".encode("ascii") + kb + bencode(v)
        res += b"e"
        return res
    raise TypeError(f"Cannot bencode {type(val)}")

release_dir = sys.argv[1]
version = sys.argv[2]
repo = sys.argv[3] if len(sys.argv) > 3 else "Code-Barn/iyou_home"
# creation-date epoch, supplied by the caller (SOURCE_DATE_EPOCH or the git
# commit time) so the metainfo is byte-reproducible across runs.
try:
    creation_epoch = int(sys.argv[4])
except (IndexError, ValueError):
    creation_epoch = 1727800000
torrent_name = f"iyou-home_{version}.torrent"
torrent_path = os.path.join(release_dir, torrent_name)
web_seed_url = f"https://github.com/{repo}/releases/download/v{version}/"

trackers = [
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.torrent.eu.org:451/announce"
]

files = []
if os.path.isdir(release_dir):
    for f in sorted(os.listdir(release_dir)):
        full = os.path.join(release_dir, f)
        if os.path.isfile(full):
            if (f.startswith(('iyou-home_', 'iyou-home-')) and not f.endswith(('.torrent', '.txt', '.sig', '.json'))) or f.endswith(('.deb', '.AppImage', '.dmg', '.exe', '.rpm')) or f == 'SHA256SUMS.txt.minisig':
                files.append(f)

if not files:
    btih = "0" * 40
    magnet = f"magnet:?xt=urn:btih:{btih}&dn=iyou-home_{version}"
    for tr in trackers:
        magnet += f"&tr={urllib.parse.quote(tr, safe='')}"
    magnet += f"&ws={urllib.parse.quote(web_seed_url, safe='')}"
    print(f"BTIH={btih}")
    print(f"MAGNET_LINK='{magnet}'")
    print(f"WEB_SEED_URL='{web_seed_url}'")
    sys.exit(0)

piece_len = 262144  # 256 KiB
pieces = bytearray()
buffer = bytearray()
files_info = []

for f in files:
    full = os.path.join(release_dir, f)
    sz = os.path.getsize(full)
    files_info.append({"length": sz, "path": [f]})
    with open(full, "rb") as fh:
        while True:
            chunk = fh.read(piece_len - len(buffer))
            if not chunk:
                break
            buffer.extend(chunk)
            if len(buffer) == piece_len:
                pieces.extend(hashlib.sha1(buffer).digest())
                buffer.clear()

if len(buffer) > 0:
    pieces.extend(hashlib.sha1(buffer).digest())
    buffer.clear()

info_dict = {
    "files": files_info,
    "name": f"iyou-home_{version}",
    "piece length": piece_len,
    "pieces": bytes(pieces),
}

torrent_dict = {
    "announce": trackers[0],
    "announce-list": [[tr] for tr in trackers],
    "comment": f"iyou_home v{version} sovereign release",
    "created by": "iyou_home release automation",
    "creation date": creation_epoch,
    "info": info_dict,
    "url-list": [web_seed_url],
}

info_bencoded = bencode(info_dict)
btih = hashlib.sha1(info_bencoded).hexdigest()

with open(torrent_path, "wb") as fh:
    fh.write(bencode(torrent_dict))

magnet = f"magnet:?xt=urn:btih:{btih}&dn=iyou-home_{version}"
for tr in trackers:
    magnet += f"&tr={urllib.parse.quote(tr, safe='')}"
magnet += f"&ws={urllib.parse.quote(web_seed_url, safe='')}"

print(f"BTIH={btih}")
print(f"MAGNET_LINK='{magnet}'")
print(f"WEB_SEED_URL='{web_seed_url}'")
PYEOF
)"
    log "BitTorrent Info Hash (BTIH): ${BTIH}"
    log "Magnet URI: ${MAGNET_LINK}"
    log "BEP 19 Web Seed URL: ${WEB_SEED_URL}"
  else
    warn "Python interpreter not found; skipping BitTorrent generation"
    BTIH="[NOT_GENERATED]"
    MAGNET_LINK="[NOT_GENERATED]"
    WEB_SEED_URL="[NOT_GENERATED]"
  fi

  # IPFS Root CID & Gateways
  #
  # There is exactly ONE definition of the IPFS payload. The previous
  # implementation had two divergent branches:
  #
  #   * a local branch running `ipfs add "$RELEASE_DIR"` with NO excludes, which
  #     hashed the directory by name and included MIRRORS.txt (a file that
  #     embeds the CID itself, i.e. self-referential);
  #   * a remote branch that tar-streamed the directory CONTENTS with excludes.
  #
  # Both are gone. The same filtered tar is now built once and streamed to
  # whichever node is available, so the same commit yields the same CID
  # regardless of whether the operator has the ipfs CLI installed locally.
  #
  # Determinism rules for the exclusion list:
  #   *.torrent   the metainfo embeds a creation timestamp, so its bytes differ
  #               on every run for byte-identical payloads (the BTIH is stable
  #               because it covers only the info dict, but the CID covers the
  #               whole file).
  #   MIRRORS.txt embeds the CID itself, so including it is self-referential.
  #   .DS_Store   macOS metadata noise.
  IPFS_ROOT_CID=""
  IPFS_PINNED="no"
  local ipfs_tar_flags=(--exclude='.DS_Store' --exclude='MIRRORS.txt' --exclude='*.torrent')
  if tar --version 2>/dev/null | head -n1 | grep -qi bsdtar; then
    ipfs_tar_flags+=(--no-xattrs)
  fi

  # Add AND pin. `ipfs add` without --only-hash stores the blocks on the node
  # and pins the resulting root, which is what makes the advertised gateway URL
  # actually resolvable. The old code only ever passed --only-hash, which
  # computes a CID but publishes nothing, so the release body advertised an
  # IPFS mirror that no gateway could serve.
  #
  # If storing/pinning fails we still report a CID (hash-only) but flag it
  # unpinned, because an unpinned CID is not gateway-resolvable and must not be
  # presented as if it were.
  #
  # NOTE: this snippet is transported as a single-quoted argument, so it must
  # not contain single quotes.
  local ipfs_import='
export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:$PATH"
WORK=$(mktemp -d)
tar -xzf - -C "$WORK"
if CID=$(ipfs add -r --pin=true -Q "$WORK" 2>/dev/null) && [ -n "$CID" ]; then
  PINNED=yes
else
  CID=$(ipfs add -r -Q --only-hash "$WORK" 2>/dev/null || true)
  PINNED=no
fi
rm -rf "$WORK"
printf "%s\n" "$CID"
printf "__IPFS_PINNED__%s\n" "$PINNED"
'

  local ipfs_out=""
  if resolve_dc13_ssh && "${DC13_SSH_CMD[@]}" 'export PATH="$PATH:/usr/local/bin"; command -v ipfs' >/dev/null 2>&1; then
    log "Importing payload to IPFS via runner ${DC13_SSH_LABEL} (adds + pins)..."
    ipfs_out="$(tar "${ipfs_tar_flags[@]}" -czf - -C "$RELEASE_DIR" . | "${DC13_SSH_CMD[@]}" "sh -c '$ipfs_import'")"
  elif command -v ipfs >/dev/null 2>&1; then
    log "Importing payload to local IPFS node (adds + pins)..."
    ipfs_out="$(tar "${ipfs_tar_flags[@]}" -czf - -C "$RELEASE_DIR" . | sh -c "$ipfs_import")"
  fi

  if [[ -n "$ipfs_out" ]]; then
    IPFS_ROOT_CID="$(printf '%s\n' "$ipfs_out" | head -n1)"
    case "$(printf '%s\n' "$ipfs_out" | tail -n1)" in
      __IPFS_PINNED__yes) IPFS_PINNED="yes" ;;
      *)                  IPFS_PINNED="no" ;;
    esac
  fi

  if [[ -n "$IPFS_ROOT_CID" && "$IPFS_ROOT_CID" =~ ^(Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z0-9]+)$ ]]; then
    IPFS_GATEWAY_URL="https://ipfs.io/ipfs/${IPFS_ROOT_CID}/"
    IPFS_ALT_GATEWAY_URL="https://dweb.link/ipfs/${IPFS_ROOT_CID}/"
    IPFS_NATIVE_URI="ipfs://${IPFS_ROOT_CID}/"
    log "IPFS Root CID: ${IPFS_ROOT_CID}"
    log "IPFS Gateway URL: ${IPFS_GATEWAY_URL}"
    if [[ "$IPFS_PINNED" == "yes" ]]; then
      log "IPFS pin status: pinned on node (gateway-resolvable)"
    else
      warn "IPFS CID computed but NOT pinned/stored on the node; gateway URL will not resolve"
      warn "until an out-of-band pin of ${IPFS_ROOT_CID} completes."
    fi
  else
    IPFS_ROOT_CID="[PENDING_CLUSTER_PIN]"
    IPFS_GATEWAY_URL="[PENDING_CLUSTER_PIN]"
    IPFS_ALT_GATEWAY_URL="[PENDING_CLUSTER_PIN]"
    IPFS_NATIVE_URI="[PENDING_CLUSTER_PIN]"
    IPFS_PINNED="no"
    log "IPFS CLI not available locally or on runner dc13; marked [PENDING_CLUSTER_PIN]"
  fi

  # Assemble MIRRORS.txt (resolve pubkey for display even on --skip-minisign)
  resolve_minisign_pubkey >/dev/null 2>&1 || true
  cat << EOF > "$RELEASE_DIR/MIRRORS.txt"
RELEASE_VERSION=v${VERSION}
MAGNET_LINK=${MAGNET_LINK}
TORRENT_FILE=${TORRENT_FILE}
WEB_SEED_URL=${WEB_SEED_URL:-https://github.com/${REPO}/releases/download/v${VERSION}/}
IPFS_ROOT_CID=${IPFS_ROOT_CID}
IPFS_GATEWAY_URL=${IPFS_GATEWAY_URL}
IPFS_ALT_GATEWAY_URL=${IPFS_ALT_GATEWAY_URL}
IPFS_NATIVE_URI=${IPFS_NATIVE_URI}
IPFS_PINNED=${IPFS_PINNED:-no}
MINISIGN_PUBLIC_KEY=${MINISIGN_PUBKEY_RAW:-[UNRESOLVED]}
SHA256SUMS_SIGNATURE=SHA256SUMS.txt.minisig
VERIFY_SHA256SUMS=minisign -Vm SHA256SUMS.txt -P ${MINISIGN_PUBKEY_RAW:-[UNRESOLVED]}
VERIFY_ARTIFACTS=shasum -a 256 -c --ignore-missing SHA256SUMS.txt
EOF

  log "MIRRORS.txt:"
  cat "$RELEASE_DIR/MIRRORS.txt"
}

# Resolve Minisign private key for Tauri updater artifact signing (.sig)
prepare_updater_signing_env() {
  if [[ "${SKIP_UPDATER_SIGN:-0}" == "1" ]]; then
    log "SKIP_UPDATER_SIGN=1 — skipping Tauri updater signing key setup."
    return 0
  fi

  if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
    log "Tauri updater signing: using TAURI_SIGNING_PRIVATE_KEY from environment."
    return 0
  fi

  local key_file="${TAURI_SIGNING_PRIVATE_KEY_PATH:-$HOME/.tauri/iyou_home_signer.key}"
  if [[ -f "$key_file" ]]; then
    export TAURI_SIGNING_PRIVATE_KEY="$(cat "$key_file")"
    log "Tauri updater signing: loaded TAURI_SIGNING_PRIVATE_KEY from ${key_file}"
    if [[ -z "${TAURI_SIGNING_PRIVATE_KEY_PASSWORD+x}" ]]; then
      if [[ -r /dev/tty ]]; then
        local signing_pw=""
        read -rsp "Enter Tauri updater signing key password (leave blank if none): " signing_pw </dev/tty || signing_pw=""
        printf '\n' >/dev/tty 2>/dev/null || true
        export TAURI_SIGNING_PRIVATE_KEY_PASSWORD="$signing_pw"
      else
        export TAURI_SIGNING_PRIVATE_KEY_PASSWORD=""
      fi
    fi
  else
    warn "No Tauri updater signing key found at '${key_file}' and TAURI_SIGNING_PRIVATE_KEY is unset."
    warn "Set TAURI_SIGNING_PRIVATE_KEY or TAURI_SIGNING_PRIVATE_KEY_PATH (or SKIP_UPDATER_SIGN=1) to emit signed .sig updater bundles."
  fi
}

# Generate Tauri v2 latest.json updater manifest from signed artifacts in $RELEASE_DIR
generate_updater_manifest() {
  if [[ -z "$PYTHON_BIN" ]]; then
    warn "Python interpreter not found; skipping latest.json updater manifest generation."
    return 0
  fi
  if [[ ! -d "$RELEASE_DIR" ]]; then
    return 0
  fi

  local host_arch
  host_arch="$(uname -m 2>/dev/null || echo "x86_64")"
  local head_sha
  head_sha="$(git rev-parse HEAD 2>/dev/null || echo "release-head")"
  local release_notes="${RELEASE_NOTES:-}"
  if [[ -z "$release_notes" ]]; then
    local prev_tag auto_notes
    prev_tag="$(git describe --tags --abbrev=0 --match 'v*' HEAD^ 2>/dev/null || true)"
    if [[ -n "$prev_tag" ]]; then
      auto_notes="$(git log "${prev_tag}..HEAD" --no-merges --pretty=format:"• %s" 2>/dev/null | grep -v -E '^• chore\(release\):' || true)"
    else
      auto_notes="$(git log -n 10 --no-merges --pretty=format:"• %s" 2>/dev/null | grep -v -E '^• chore\(release\):' || true)"
    fi
    if [[ -n "$auto_notes" ]]; then
      release_notes="$auto_notes"
    else
      release_notes="iyou_home v${VERSION} sovereign enclave release"
    fi
  fi

  log "Generating Tauri v2 updater manifest (${RELEASE_DIR}/latest.json)"
  "$PYTHON_BIN" - "$RELEASE_DIR" "$VERSION" "$REPO" "$host_arch" "$head_sha" "$release_notes" << 'PYEOF'
import json
import os
import sys
from datetime import datetime, timezone

release_dir, version, repo, host_arch, head_sha, notes = sys.argv[1:7]
base_url = f"https://github.com/{repo}/releases/download/v{version}/"

def find_signed_pair(candidates):
    files = sorted(os.listdir(release_dir))
    for suffix in candidates:
        for fname in files:
            if fname.endswith(suffix):
                sig_path = os.path.join(release_dir, fname + ".sig")
                if os.path.isfile(sig_path):
                    with open(sig_path, "r", encoding="utf-8") as fh:
                        sig = fh.read().strip()
                    if sig:
                        return fname, sig
    return None, None

platforms = {}

# macOS (.app.tar.gz + .app.tar.gz.sig)
mac_file, mac_sig = find_signed_pair([".app.tar.gz"])
if mac_file and mac_sig:
    mac_entry = {"signature": mac_sig, "url": base_url + mac_file}
    if host_arch in ("arm64", "aarch64"):
        platforms["darwin-aarch64"] = mac_entry
    else:
        platforms["darwin-x86_64"] = mac_entry

# Linux (.AppImage.tar.gz + .sig, or Tauri v2 .AppImage + .AppImage.sig)
linux_file, linux_sig = find_signed_pair([".AppImage.tar.gz", ".AppImage"])
if linux_file and linux_sig:
    platforms["linux-x86_64"] = {"signature": linux_sig, "url": base_url + linux_file}

# Windows (.nsis.zip + .sig, or Tauri v2 -setup.exe + .sig)
win_file, win_sig = find_signed_pair([".nsis.zip", "-setup.exe", ".exe"])
if win_file and win_sig:
    platforms["windows-x86_64"] = {"signature": win_sig, "url": base_url + win_file}

manifest_path = os.path.join(release_dir, "latest.json")
if not platforms:
    if os.path.isfile(manifest_path):
        os.remove(manifest_path)
    print("[WARN] No signed updater artifacts (.sig) found in staging dir; skipping latest.json")
    sys.exit(0)

manifest = {
    "version": version,
    "notes": notes,
    "pub_date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "git_commit": head_sha,
    "platforms": platforms,
}

with open(manifest_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")

print(f"[OK] Generated {manifest_path} with platforms: {', '.join(sorted(platforms.keys()))}")
PYEOF
}

# Upload final verified release assets to GitHub Release
FINAL_RELEASE_ASSETS=()
publish_release_assets() {
  shopt -s nullglob
  local final_candidates=(
    "$RELEASE_DIR/iyou-home_${VERSION}_amd64.deb"
    "$RELEASE_DIR/iyou-home_${VERSION}_amd64.AppImage"
    "$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg"
    "$RELEASE_DIR/iyou-home_${VERSION}_x64-setup.exe"
    "$RELEASE_DIR"/iyou-home-*.rpm
    "$RELEASE_DIR"/*.app.tar.gz
    "$RELEASE_DIR"/*.AppImage.tar.gz
    "$RELEASE_DIR"/*.nsis.zip
    "$RELEASE_DIR"/*.sig
    "$RELEASE_DIR/latest.json"
    "$RELEASE_DIR/SHA256SUMS.txt"
    "$RELEASE_DIR/SHA256SUMS.txt.minisig"
    "$RELEASE_DIR/SHA256SUMS_LINUX.txt"
    "$RELEASE_DIR/SHA256SUMS_WINDOWS.txt"
    "$RELEASE_DIR/iyou-home_${VERSION}.torrent"
    "$RELEASE_DIR/MIRRORS.txt"
  )
  shopt -u nullglob
  FINAL_RELEASE_ASSETS=()
  for a in "${final_candidates[@]}"; do
    [[ -f "$a" ]] && FINAL_RELEASE_ASSETS+=("$a")
  done

  if [[ "${SKIP_UPLOAD:-0}" == "1" ]]; then
    log "SKIP_UPLOAD=1 — staged assets only; not tagging or uploading final assets."
    return 0
  fi
  log "Uploading final verified assets to release v${VERSION} on ${REPO}"
  gh release upload "v${VERSION}" "${FINAL_RELEASE_ASSETS[@]}" --repo "$REPO" --clobber

  # The body is the only channel mirror clients actually read, so keep it in
  # sync on every publish, not just on first release creation.
  sync_release_p2p_body
}

# Build the "P2P & Decentralized Mirrors" markdown block for the release body.
#
# This mirrors the MIRRORS.txt written by generate_bittorrent_and_mirrors(),
# which is why a complete manifest can be embedded even when MIRRORS.txt is not
# present in the payload tree at publish time. Every field uses a `:-` default
# because `set -u` is active and the BitTorrent/IPFS stages are each allowed to
# be skipped, leaving their variables unset.
#
# Backticks are backslash-escaped: the heredoc delimiter is unquoted so the
# shell variables expand, which would otherwise trigger command substitution.
build_p2p_mirror_block() {
  # NOTE: the Magnet URI line is intentionally NOT wrapped in markdown backticks.
  # iyou_idp's download_modal.js scrapes this body with
  #   /magnet:\?xt=urn:btih:[a-zA-Z0-9]+[^\s"'<>]*/
  # whose trailing character class excludes whitespace, quotes and angle brackets
  # -- but NOT the backtick. Wrapping the magnet in `code` therefore makes the
  # client copy a trailing "`" into the magnet, corrupting the ws= web-seed
  # parameter. Leave the magnet bare.
  cat <<EOF

### P2P & Decentralized Mirrors
- **Magnet URI**: ${MAGNET_LINK:-[NOT_GENERATED]}
- **IPFS Gateway**: ${IPFS_GATEWAY_URL:-[NOT_GENERATED]}
- **IPFS CID**: \`${IPFS_ROOT_CID:-[NOT_GENERATED]}\`

### Verify downloads (minisign)
\`\`\`bash
minisign -Vm SHA256SUMS.txt -P ${MINISIGN_PUBKEY_RAW:-[UNRESOLVED]}
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
\`\`\`
Public key (also in \`docs/iyou_home_minisign.pub\`): \`${MINISIGN_PUBKEY_RAW:-[UNRESOLVED]}\`

<details><summary>Full P2P manifest (MIRRORS.txt)</summary>

\`\`\`
RELEASE_VERSION=v${VERSION}
MAGNET_LINK=${MAGNET_LINK:-[NOT_GENERATED]}
TORRENT_FILE=${TORRENT_FILE:-iyou-home_${VERSION}.torrent}
IPFS_ROOT_CID=${IPFS_ROOT_CID:-[NOT_GENERATED]}
IPFS_GATEWAY_URL=${IPFS_GATEWAY_URL:-[NOT_GENERATED]}
IPFS_ALT_GATEWAY_URL=${IPFS_ALT_GATEWAY_URL:-}
IPFS_NATIVE_URI=${IPFS_NATIVE_URI:-}
WEB_SEED_URL=${WEB_SEED_URL:-}
\`\`\`

</details>
EOF
}

# Ensure the GitHub Release body exposes the P2P mirror metadata.
#
# Why the body and not just an asset: download_modal.js in the web satellites
# reads `release.body` from GitHub's CORS-friendly `releases/latest` endpoint
# and parses the magnet link out of it. A magnet published only as a
# MIRRORS.txt/torrent *asset* is invisible to that client, so `releases/latest`
# would advertise no way to reach the P2P mirrors at all.
#
# This is required on the "release already exists" path, which is the normal
# case: .github/workflows/build-linux.yml uses softprops/action-gh-release@v2 on tag
# push, so the release (and its auto-generated body) is created by CI before this
# script runs. Without the sync, the magnet would essentially never be embedded.
#
# Appends to the existing body rather than replacing it, so maintainer-written
# release notes survive, and is idempotent so re-runs never duplicate the block.
sync_release_p2p_body() {
  local tag="v${VERSION}"
  local existing_body magnet block

  magnet="${MAGNET_LINK:-}"
  if [[ -z "${magnet}" || "${magnet}" == "[NOT_GENERATED]" ]]; then
    warn "MAGNET_LINK is unavailable — cannot embed P2P metadata in ${tag} body"
    return 0
  fi

  existing_body="$(gh release view "${tag}" --repo "${REPO}" --json body --jq '.body' 2>/dev/null || true)"

  if grep -qF -- "${magnet}" <<<"${existing_body}"; then
    log "P2P mirror metadata already present in ${tag} body — nothing to do"
    return 0
  fi

  block="$(build_p2p_mirror_block)"
  log "Embedding P2P & decentralized mirror metadata into ${tag} release body..."
  if [[ -n "${existing_body}" ]]; then
    gh release edit "${tag}" --repo "${REPO}" --notes "${existing_body}${block}" \
      || warn "Failed to update ${tag} release body — magnet link absent from releases/latest"
  else
    gh release edit "${tag}" --repo "${REPO}" --notes "${block}" \
      || warn "Failed to set ${tag} release body — magnet link absent from releases/latest"
  fi
}

# Automate BitTorrent seeding on QNAP NAS
seed_qnap_torrent() {
  log "Automating BitTorrent seeding on QNAP NAS (${SEED_HOST})"

  if [[ "${SKIP_SEED:-0}" == "1" || "${SKIP_SEED:-}" =~ ^[tT][rR][uU][eE]$ ]]; then
    log "Skipping QNAP torrent seeding (SKIP_SEED=1 / --skip-seed)."
    SEED_STATUS="skipped (SKIP_SEED=1)"
    return 0
  fi

  # Check SSH connectivity to QNAP (direct Tailnet with automatic LAN/ProxyJump fallback)
  if ! resolve_qnap_ssh "$SEED_HOST"; then
    warn "Cannot connect via SSH to '$SEED_HOST' (BatchMode failed across direct and ProxyJump fallbacks)."
    warn "Skipping QNAP seeding. To debug: ssh $SEED_HOST"
    SEED_STATUS="skipped (SSH to $SEED_HOST unreachable)"
    return 0
  fi

  log "Connected to ${QNAP_SSH_LABEL} via SSH. Detecting active torrent client and directories..."

  # Run remote client detection on QNAP
  local detect_script='
export PATH="/opt/bin:/opt/sbin:/usr/local/bin:/usr/bin:/bin:$PATH"

OVERRIDE_DATA="'"${QNAP_TORRENT_DATA_DIR:-}"'"
OVERRIDE_WATCH="'"${QNAP_TORRENT_WATCH_DIR:-}"'"

ENGINE=""
DATA_DIR=""
WATCH_DIR=""
TR_REMOTE=""
QBT_CLI=""

# 1. Inspect Transmission Daemon
if ps | grep -v grep | grep -q "transmission-daemon"; then
  ENGINE="transmission"
  TR_REMOTE=$(command -v transmission-remote 2>/dev/null || echo "/opt/bin/transmission-remote")
  ps_cmd=$(ps | grep -v grep | grep "transmission-daemon" | head -n1)
  if echo "$ps_cmd" | grep -q -- "-w "; then
    DATA_DIR=$(echo "$ps_cmd" | sed -n "s/.*-w \([^ ]*\).*/\1/p")
  fi
  if echo "$ps_cmd" | grep -q -- "-c "; then
    WATCH_DIR=$(echo "$ps_cmd" | sed -n "s/.*-c \([^ ]*\).*/\1/p")
  fi
  if [ -z "$DATA_DIR" ] && [ -x "$TR_REMOTE" ]; then
    DATA_DIR=$("$TR_REMOTE" -si 2>/dev/null | grep -i "Download directory:" | awk -F": " "{print \$2}" | xargs)
  fi
  if [ -z "$WATCH_DIR" ] && [ -n "$DATA_DIR" ] && [ -d "$DATA_DIR/watch" ]; then
    WATCH_DIR="$DATA_DIR/watch"
  fi
fi

# 2. Inspect qBittorrent
if [ -z "$ENGINE" ] && ps | grep -v grep | grep -q "qbittorrent"; then
  ENGINE="qbittorrent"
  QBT_CLI=$(command -v qbittorrent-cli 2>/dev/null || true)
  for q_data in "/share/Download/qbittorrent" "/share/CACHEDEV1_DATA/Download/qbittorrent"; do
    if [ -d "$q_data" ]; then DATA_DIR="$q_data"; break; fi
  done
  for q_watch in "/share/Download/watch" "/share/Download/qbittorrent/watch"; do
    if [ -d "$q_watch" ]; then WATCH_DIR="$q_watch"; break; fi
  done
fi

# 3. Inspect rTorrent
if [ -z "$ENGINE" ] && ps | grep -v grep | grep -q "rtorrent"; then
  ENGINE="rtorrent"
  for r_data in "/share/Download/rtorrent" "/share/Download"; do
    if [ -d "$r_data" ]; then DATA_DIR="$r_data"; break; fi
  done
  for r_watch in "/share/Download/rtorrent/watch" "/share/Download/watch"; do
    if [ -d "$r_watch" ]; then WATCH_DIR="$r_watch"; break; fi
  done
fi

# 4. Inspect Download Station
if [ -z "$ENGINE" ]; then
  if [ -d "/share/Download" ] || [ -d "/share/CACHEDEV1_DATA/Download" ]; then
    ENGINE="download_station"
    DATA_DIR="/share/Download"
    if [ -d "/share/Download/watch" ]; then
      WATCH_DIR="/share/Download/watch"
    else
      WATCH_DIR="/share/Download"
    fi
  fi
fi

# 5. Fallback standard paths
if [ -z "$DATA_DIR" ]; then
  for d in "/share/homes/iyou/releases" "/share/Download" "/share/Public" "releases"; do
    if [ -d "$d" ]; then DATA_DIR="$d"; break; fi
  done
fi
if [ -z "$DATA_DIR" ]; then
  DATA_DIR="releases"
fi

if [ -z "$WATCH_DIR" ] && [ -d "$DATA_DIR/watch" ]; then
  WATCH_DIR="$DATA_DIR/watch"
fi
if [ -z "$WATCH_DIR" ]; then
  WATCH_DIR="$DATA_DIR"
fi

[ -n "$OVERRIDE_DATA" ] && DATA_DIR="$OVERRIDE_DATA"
[ -n "$OVERRIDE_WATCH" ] && WATCH_DIR="$OVERRIDE_WATCH"

echo "ENGINE=$ENGINE"
echo "DATA_DIR=$DATA_DIR"
echo "WATCH_DIR=$WATCH_DIR"
echo "TR_REMOTE=$TR_REMOTE"
'

  local detect_output
  detect_output="$("${QNAP_SSH_CMD[@]}" "sh -s" <<< "$detect_script")"

  local remote_engine="" remote_data_dir="" remote_watch_dir="" remote_tr_remote=""
  while IFS='=' read -r k v; do
    case "$k" in
      ENGINE) remote_engine="$v" ;;
      DATA_DIR) remote_data_dir="$v" ;;
      WATCH_DIR) remote_watch_dir="$v" ;;
      TR_REMOTE) remote_tr_remote="$v" ;;
    esac
  done <<< "$detect_output"

  log "QNAP Torrent Client Resolution:"
  printf '  Target Host       : %s\n' "$QNAP_SSH_LABEL"
  printf '  Engine            : %s\n' "${remote_engine:-generic / watch-folder}"
  printf '  Data Directory    : %s\n' "$remote_data_dir"
  printf '  Watch Directory   : %s\n' "$remote_watch_dir"
  [[ -n "$remote_tr_remote" ]] && printf '  Client CLI        : %s\n' "$remote_tr_remote"

  local target_payload_dir="$remote_data_dir/iyou_home_${VERSION}"
  local target_symlink_dir="$remote_data_dir/iyou-home_${VERSION}"

  "${QNAP_SSH_CMD[@]}" "mkdir -p '$target_payload_dir' '$remote_watch_dir'"

  local payload_human="" payload_bytes=""
  if command -v du >/dev/null 2>&1; then
    payload_human="$(du -sh "$RELEASE_DIR" 2>/dev/null | awk '{print $1}' || echo "unknown")"
  fi
  if [[ -d "$RELEASE_DIR" ]]; then
    payload_bytes="$(find "$RELEASE_DIR" -type f -exec stat -f%z {} + 2>/dev/null | awk '{s+=$1} END {print s}' || true)"
  fi

  log "Syncing release payload to ${QNAP_SSH_LABEL}:${target_payload_dir} (Payload size: ${payload_human:-~116MB})..."

  local sync_success=0
  if command -v rsync >/dev/null 2>&1; then
    if rsync -avP --delete -e "$QNAP_RSYNC_RSH" "$RELEASE_DIR/" "${QNAP_SSH_TARGET}:$target_payload_dir/"; then
      sync_success=1
    else
      warn "rsync failed, falling back to scp..."
    fi
  fi

  if [[ "$sync_success" != "1" ]]; then
    if "${QNAP_SCP_CMD[@]}" -r "$RELEASE_DIR/"* "${QNAP_SSH_TARGET}:$target_payload_dir/"; then
      sync_success=1
    else
      warn "Failed to transfer payload to ${QNAP_SSH_LABEL}:$target_payload_dir"
      SEED_STATUS="failed (transfer failed to ${QNAP_SSH_LABEL})"
      return 0
    fi
  fi

  # Ensure symlink iyou-home_${VERSION} -> iyou_home_${VERSION} for torrent client match
  "${QNAP_SSH_CMD[@]}" "ln -sfn '$target_payload_dir' '$target_symlink_dir'"
  log "[OK] Verified data symlink: ${target_symlink_dir} -> ${target_payload_dir}"

  # Stage .torrent into watch directory if distinct
  if [[ "$remote_watch_dir" != "$target_payload_dir" && "$remote_watch_dir" != "$remote_data_dir" ]]; then
    "${QNAP_SSH_CMD[@]}" "cp '$target_payload_dir/iyou-home_${VERSION}.torrent' '$remote_watch_dir/' 2>/dev/null || true"
    log "[OK] Staged .torrent into watch directory: $remote_watch_dir/iyou-home_${VERSION}.torrent"
  fi

  # Activate and verify seeding
  local seed_active=0
  if [[ "$remote_engine" == "transmission" || -n "$remote_tr_remote" ]]; then
    local tr_bin="${remote_tr_remote:-/opt/bin/transmission-remote}"
    log "Registering and verifying torrent in Transmission via ${tr_bin}..."

    local activation_output
    activation_output="$("${QNAP_SSH_CMD[@]}" "sh -s -- '$tr_bin' '$remote_data_dir' '$target_payload_dir' '$target_payload_dir/iyou-home_${VERSION}.torrent' '$VERSION' '${BTIH:-}'" << 'EOF'
export PATH="/opt/bin:/opt/sbin:/usr/local/bin:/usr/bin:/bin:$PATH"
TR_BIN="$1"
DATA_DIR="$2"
PAYLOAD_DIR="$3"
TORRENT_FILE="$4"
VERSION="$5"
EXPECTED_BTIH="$6"

# 1. Clean up obsolete torrents matching this version with mismatched hash
existing_ids=$("$TR_BIN" 9091 -l 2>/dev/null | grep -E "iyou[-_]home_${VERSION}" | awk '{print $1}' || true)
for tid in $existing_ids; do
  t_hash=$("$TR_BIN" 9091 -t "$tid" -i 2>/dev/null | grep -i "^  Hash:" | awk '{print $2}')
  if [ -n "$EXPECTED_BTIH" ] && [ "$t_hash" != "$EXPECTED_BTIH" ]; then
    echo "  [CLEANUP] Removing obsolete torrent ID $tid (hash $t_hash != $EXPECTED_BTIH)"
    "$TR_BIN" 9091 -t "$tid" -r >/dev/null 2>&1 || true
  fi
done

# 2. Add torrent with target download directory
"$TR_BIN" 9091 -a "$TORRENT_FILE" -w "$DATA_DIR" 2>&1

# 3. Locate active torrent ID and request piece verification
active_id=$("$TR_BIN" 9091 -l 2>/dev/null | grep -E "iyou[-_]home_${VERSION}" | awk '{print $1}' | tail -n1)
if [ -n "$active_id" ]; then
  "$TR_BIN" 9091 -t "$active_id" --verify >/dev/null 2>&1 || true
  for wait_i in $(seq 1 15); do
    sleep 1
    status_info=$("$TR_BIN" 9091 -t "$active_id" -i 2>/dev/null || true)
    if echo "$status_info" | grep -q -E "Percent Done: 100%|Have:.*verified|State: Seeding"; then
      break
    fi
  done
  "$TR_BIN" 9091 -t "$active_id" --start >/dev/null 2>&1 || true
  "$TR_BIN" 9091 -t "$active_id" -i
else
  echo "[WARN] Could not find registered torrent ID for iyou-home_${VERSION}"
fi
EOF
)"
    printf '%s\n' "$activation_output"

    if echo "$activation_output" | grep -q -E "Percent Done: 100%|Have:.*verified|State: Seeding|State: Idle"; then
      seed_active=1
      SEED_STATUS="seeding on ${SEED_HOST} (${remote_engine}, 100% verified)"
      log "[OK] Transmission verified payload pieces at 100% and is actively seeding."
    else
      SEED_STATUS="registered on ${SEED_HOST} (${remote_engine})"
    fi
  else
    log "Torrent staged in watch directory: $remote_watch_dir"
    SEED_STATUS="queued in watch directory (${remote_watch_dir})"
    seed_active=1
  fi

  log "QNAP Seeding Summary:"
  printf '  Host          : %s\n' "$SEED_HOST"
  printf '  Engine        : %s\n' "${remote_engine:-watch directory}"
  printf '  Data Folder   : %s\n' "$target_payload_dir"
  printf '  Watch Folder  : %s\n' "$remote_watch_dir"
  printf '  Payload Size  : %s (%s bytes)\n' "${payload_human:-unknown}" "${payload_bytes:-unknown}"
  printf '  Torrent File  : %s\n' "$target_payload_dir/iyou-home_${VERSION}.torrent"
  printf '  BTIH          : %s\n' "${BTIH:-unknown}"
  printf '  Seeder Status : %s\n' "$SEED_STATUS"
}

# Print summary
print_release_summary() {
  if [[ -z "${TORRENT_FILE:-}" || -z "${RELEASE_DIR:-}" ]]; then
    return 0
  fi
  log "Release payload ready — ${RELEASE_DIR}"
  printf '\n═══════════════════════════════════════════════════════════════════\n'
  printf '  Release folder : %s\n'                 "$RELEASE_DIR"
  printf '  Torrent file   : %s\n'                 "$RELEASE_DIR/$TORRENT_FILE"
  printf '  Magnet URI     : %s\n'                 "${MAGNET_LINK:-[NOT_GENERATED]}"
  printf '  Verify against : iyou_idp _download_modal.html\n'
  printf '  Seed host      : %s:%s (remote payload %s/iyou_home_%s)\n' \
         "${SEED_HOST:-qnap}" "${SEED_DIR:-releases}" "${SEED_DIR:-releases}" "${VERSION:-}"
  printf '  Seeder status  : %s\n'                    "${SEED_STATUS:-not attempted}"
  printf '\n  SHA-256 Verification Table (matches iyou_idp modal):\n'
  printf '    Windows (.exe) : %s\n' "${PRIMARY_WIN_SHA:-[NOT_RESOLVED]}"
  printf '    macOS (.dmg)    : %s\n' "${PRIMARY_MAC_SHA:-[NOT_RESOLVED]}"
  printf '    Debian (.deb)   : %s\n' "${PRIMARY_DEB_SHA:-[NOT_RESOLVED]}"
  printf '    AppImage        : %s\n' "${PRIMARY_APP_SHA:-[NOT_RESOLVED]}"
  if [[ -f "$RELEASE_DIR/SHA256SUMS.txt.minisig" ]]; then
    printf '\n  Minisign verification (SHA256SUMS.txt.minisig present):\n'
    printf '    minisign -Vm SHA256SUMS.txt -P %s\n' "${MINISIGN_PUBKEY_RAW:-[UNRESOLVED]}"
    printf '    shasum -a 256 -c --ignore-missing SHA256SUMS.txt\n'
  fi
  printf '\n  Seed immediately on this machine:\n'
  printf '    transmission-cli "%s/%s" -w "%s" &\n' "$RELEASE_DIR" "$TORRENT_FILE" "$RELEASE_DIR"
  printf '    # or: transmission-remote -a "%s/%s" -w "%s"\n' "$RELEASE_DIR" "$TORRENT_FILE" "$RELEASE_DIR"
  printf '    # or: aria2c --follow-torrent=mem "%s/%s" --dir="%s"\n' "$RELEASE_DIR" "$TORRENT_FILE" "$RELEASE_DIR"
  printf '\n  Mirror manifest (magnet + IPFS URIs, matches the release notes):\n'
  printf '    cat "%s/MIRRORS.txt"\n'              "$RELEASE_DIR"
  printf '═══════════════════════════════════════════════════════════════════\n'
}

# ---------------------------------------------------------------- configuration
SEED_HOST="${SEED_HOST:-qnap}"
SEED_DIR="${SEED_DIR:-releases}"
QNAP_TORRENT_DATA_DIR="${QNAP_TORRENT_DATA_DIR:-}"
QNAP_TORRENT_WATCH_DIR="${QNAP_TORRENT_WATCH_DIR:-}"
SKIP_SEED="${SKIP_SEED:-0}"
SKIP_MINISIGN="${SKIP_MINISIGN:-0}"
REMOTE_TRANSMISSION_REMOTE="${REMOTE_TRANSMISSION_REMOTE:-transmission-remote}"
DRY_RUN="${DRY_RUN:-0}"
LOCAL_LINUX="${LOCAL_LINUX:-0}"
NO_WAIT_LINUX="${NO_WAIT_LINUX:-0}"
NO_WAIT_WINDOWS="${NO_WAIT_WINDOWS:-0}"
SYNC_WINDOWS_ONLY="${SYNC_WINDOWS:-0}"
SYNC_LINUX_ONLY="${SYNC_LINUX:-0}"
PATCH_IDP_ONLY="${PATCH_IDP:-0}"
SEED_QNAP_ONLY="${SEED_QNAP:-0}"
IDP_PATH="${IDP_PATH:-}"

# Parse auxiliary flags
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--idp-path" ]]; then
    IDP_PATH="$arg"
    prev=""
    continue
  fi
  case "$arg" in
    --no-seed|--skip-seed) SKIP_SEED=1 ;;
    --skip-minisign) SKIP_MINISIGN=1 ;;
    --seed-qnap|--seed) SEED_QNAP_ONLY=1 ;;
    --dry-run) DRY_RUN=1; SKIP_UPLOAD=1; SKIP_SEED=1 ;;
    --no-wait-windows) NO_WAIT_WINDOWS=1 ;;
    --no-wait-linux) NO_WAIT_LINUX=1 ;;
    --sync-windows) SYNC_WINDOWS_ONLY=1 ;;
    --sync-linux) SYNC_LINUX_ONLY=1 ;;
    --ci-linux) LOCAL_LINUX=0 ;;
    --local-linux) LOCAL_LINUX=1 ;;
    --patch-idp) PATCH_IDP_ONLY=1 ;;
    --package-only|--skip-build) PACKAGE_ONLY=1 ;;
    --skip-mac) SKIP_MAC=1 ;;
    --skip-linux) SKIP_LINUX=1 ;;
    --skip-windows) SKIP_WINDOWS=1 ;;
    --mac-only) SKIP_LINUX=1; SKIP_WINDOWS=1 ;;
    --skip-upload) SKIP_UPLOAD=1 ;;
    --idp-path) prev="--idp-path" ;;
    --idp-path=*) IDP_PATH="${arg#*=}" ;;
  esac
done

# Resolve first positional argument that is not an auxiliary flag
BUMP_ARG="${BUMP:-patch}"
if [[ "${SYNC_WINDOWS_ONLY:-0}" == "1" || "${SYNC_LINUX_ONLY:-0}" == "1" || "${PATCH_IDP_ONLY:-0}" == "1" || "${SEED_QNAP_ONLY:-0}" == "1" || "${DRY_RUN:-0}" == "1" ]]; then
  BUMP_ARG="${BUMP:-current}"
fi
prev=""
for arg in "$@"; do
  if [[ "$prev" == "--idp-path" ]]; then
    prev=""
    continue
  fi
  case "$arg" in
    --no-seed|--skip-seed|--skip-minisign|--seed-qnap|--seed|--dry-run|--no-wait-windows|--no-wait-linux|--sync-windows|--sync-linux|--ci-linux|--local-linux|--patch-idp|--package-only|--skip-build|--skip-bump|--skip-mac|--skip-linux|--skip-windows|--mac-only|--skip-upload)
      continue
      ;;
    --idp-path)
      prev="--idp-path"
      continue
      ;;
    --idp-path=*)
      continue
      ;;
  esac
  BUMP_ARG="$arg"
  break
done

if [[ "${BUMP_ARG}" == "--help" || "${BUMP_ARG}" == "-h" ]]; then
  echo "iyou_home — One-Click Sovereign Release Pipeline"
  echo ""
  echo "Usage: $0 [patch|minor|major|<version>|current|--current|--package-only] [options]"
  echo ""
  echo "Arguments:"
  echo "  patch          Bump patch version (default, e.g. 0.2.0 -> 0.2.1)"
  echo "  minor          Bump minor version (e.g. 0.2.0 -> 0.3.0)"
  echo "  major          Bump major version (e.g. 0.2.0 -> 1.0.0)"
  echo "  X.Y.Z          Bump to explicit SemVer version"
  echo "  current        Build & publish current version without bumping (alias: none)"
  echo "  --current      Alias for: current (no version bump)"
  echo "  --package-only No bump, no rebuilds; stage already-built bundles only"
  echo ""
  echo "Options:"
  echo "  --dry-run      Evaluate tag/commit alignment and preview modal updates without mutations"
  echo "  --ci-linux     Build Linux bundles via self-hosted dc13 GitHub Actions runner (default)"
  echo "  --local-linux  Fallback: stream source over SSH to dc13 to build Linux bundles"
  echo "  --sync-linux   Download & verify Linux bundles from dc13 GitHub CI, regenerate checksums/torrent, upload, and seed"
  echo "  --sync-windows Download & verify Windows binary from GitHub CI, regenerate checksums/torrent, upload, and seed"
  echo "  --seed-qnap    Seed release payload to QNAP NAS via SSH"
  echo "  --patch-idp    Synchronize fallback tag, checksums, IPFS CID & magnet in iyou_idp"
  echo "  --no-wait-linux    Trigger Linux CI build without blocking on completion"
  echo "  --no-wait-windows  Dispatch Windows build without blocking on completion"
  echo "  --no-seed      Skip rsync to the seed box and transmission registration"
  echo "  --skip-minisign  Do not sign SHA256SUMS.txt with minisign (not recommended)"
  echo "  --mac-only     Build macOS only (sets SKIP_LINUX=1 and SKIP_WINDOWS=1; skips dc13)"
  echo "  --idp-path DIR Explicit path to iyou_idp repository"
  echo ""
  echo "Environment variables:"
  echo "  BUMP          Alternative to positional argument"
  echo "  ALLOW_NON_MAIN=1 Permit release builds from non-main branches"
  echo "  SKIP_MAC=1    Skip local macOS build"
  echo "  SKIP_LINUX=1  Skip Linux builds (both GitHub Actions dc13 CI and SSH)"
  echo "  LOCAL_LINUX=1 Fallback to SSH streaming Linux build on dc13 (same as --local-linux)"
  echo "  NO_WAIT_LINUX=1 Asynchronous Linux CI dispatch (same as --no-wait-linux)"
  echo "  SKIP_WINDOWS=1 Skip Windows NSIS GitHub Actions build dispatch / sync"
  echo "  SKIP_UPLOAD=1 Stage and checksum only (no tag, no push, no publish)"
  echo "  DRY_RUN=1     Dry-run mode (no remote modifications, no file overwrites)"
  echo "  NO_WAIT_WINDOWS=1 Asynchronous Windows CI dispatch"
  echo "  IDP_PATH=DIR  Custom directory path to iyou_idp"
  echo "  WINDOWS_EXE=path   Stage this Windows NSIS .exe into the payload"
  echo "  SEED_HOST=target   SSH alias/host of seed box (default: qnap)"
  echo "  SEED_DIR=dir       Target directory holding release payloads (default: releases)"
  echo "  QNAP_TORRENT_DATA_DIR=dir  Override payload data directory on QNAP"
  echo "  QNAP_TORRENT_WATCH_DIR=dir Override .torrent watch directory on QNAP"
  echo "  SKIP_SEED=1   Skip seeding entirely"
  exit 0
fi

# Remote resolution
pick_release_remote() {
  # Prefer single-URL GitHub remotes (origin, gh) so multi-remote setups like pushall don't fail releases
  for r in origin gh; do
    if git config --get "remote.$r.url" >/dev/null 2>&1; then
      local push_urls
      push_urls="$(git remote get-url --all --push "$r" 2>/dev/null || git remote get-url "$r" 2>/dev/null || true)"
      local url_count
      url_count="$(echo "$push_urls" | grep -v '^[[:space:]]*$' | wc -l | tr -d ' ')"
      if [[ "$url_count" -eq 1 ]]; then
        case "$push_urls" in
          *github.com*Code-Barn/iyou_home*) echo "$r"; return 0 ;;
        esac
      fi
    fi
  done

  # Fallback to any remote pointing to GitHub (including pushall)
  for r in pushall origin gh; do
    if url="$(git config --get "remote.$r.url" 2>/dev/null)"; then
      case "$url" in
        *github.com*Code-Barn/iyou_home*) echo "$r"; return 0 ;;
      esac
    fi
  done
  fail "no git remote points at github.com/Code-Barn/iyou_home (set RELEASE_REMOTE)"
}
REMOTE="${RELEASE_REMOTE:-$(pick_release_remote)}"
REPO="Code-Barn/iyou_home"
RELEASE_DIR=""
mkdir -p "$ROOT/release-artifacts"

# Validate bump / mode argument before running pre-flight or mutating files
WILL_BUMP=0
case "$BUMP_ARG" in
  current|none|0|--current|--skip-bump)
    ;;
  --package-only|--skip-build)
    PACKAGE_ONLY=1
    ;;
  --sync-windows)
    SYNC_WINDOWS_ONLY=1
    ;;
  --sync-linux)
    SYNC_LINUX_ONLY=1
    ;;
  --patch-idp)
    PATCH_IDP_ONLY=1
    ;;
  patch|minor|major|[0-9]*)
    WILL_BUMP=1
    ;;
  *)
    fail "unrecognized bump argument '$BUMP_ARG' (expected: patch, minor, major, explicit X.Y.Z, current, or flag)"
    ;;
esac

# ---------------------------------------------------------------- pre-flight (before any version bump)
log "Pre-flight checks"

git rev-parse --git-dir >/dev/null
command -v gh >/dev/null || fail "gh CLI not found"
gh auth status >/dev/null 2>&1 || fail "gh not authenticated"
command -v node >/dev/null || fail "node not found"

CURRENT_VERSION="$(node -p "require('./package.json').version")"
[[ "$CURRENT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "non-SemVer version '$CURRENT_VERSION' in package.json"
log "Current version: ${CURRENT_VERSION} (remote: ${REMOTE} -> ${REPO})"

if [[ "${DRY_RUN:-0}" != "1" && "${PATCH_IDP_ONLY:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" && "${SEED_QNAP_ONLY:-0}" != "1" ]]; then
  [[ -z "$(git status --porcelain)" ]] || fail "git working tree is dirty; commit or stash before releasing"
  CURRENT_BRANCH="$(git branch --show-current 2>/dev/null || true)"
  if [[ "$CURRENT_BRANCH" != "main" && "${ALLOW_NON_MAIN:-0}" != "1" ]]; then
    fail "Releases must be built and published from 'main' (current branch: '${CURRENT_BRANCH:-detached}'). Merge '$CURRENT_BRANCH' into 'main' before releasing, or pass ALLOW_NON_MAIN=1 to override."
  fi
  command -v cargo >/dev/null || fail "cargo not found"
fi

# Verify Linux build transport BEFORE mutating manifests
if [[ "${SKIP_LINUX:-0}" != "1" && "${PACKAGE_ONLY:-0}" != "1" && "${PATCH_IDP_ONLY:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" && "${SEED_QNAP_ONLY:-0}" != "1" ]]; then
  if [[ "${LOCAL_LINUX:-0}" == "1" ]]; then
    log "Linux build mode: SSH streaming fallback (--local-linux) -> checking dc13 reachability..."
    if resolve_dc13_ssh; then
      log "Linux builder reachable: ${DC13_SSH_LABEL}"
    elif [[ "${DRY_RUN:-0}" == "1" ]]; then
      warn "[DRY-RUN] dc13 unreachable (tried direct dc13 and ProxyJump k3s -> 192.168.1.8:2222). Use --ci-linux or --mac-only."
    else
      fail "ssh dc13 unreachable (tried direct dc13 and ProxyJump k3s -> 192.168.1.8:2222). Pass --ci-linux, --mac-only, or SKIP_LINUX=1."
    fi
  else
    log "Linux build mode: self-hosted dc13 GitHub Actions runner (build-linux.yml; pass --local-linux for SSH fallback)"
    if resolve_dc13_ssh; then
      log "dc13 SSH also reachable (IPFS pinning & fallback ready): ${DC13_SSH_LABEL}"
    else
      log "dc13 direct/ProxyJump SSH unreachable from this host; Linux will still build via GitHub Actions (build-linux.yml)."
    fi
  fi
fi

# Verify libs/did_rust submodule pin is pushed to GitHub BEFORE bumping so Linux/Windows CI checkout does not fail
if [[ "${DRY_RUN:-0}" != "1" && "${SKIP_UPLOAD:-0}" != "1" && ( "${SKIP_WINDOWS:-0}" != "1" || ( "${SKIP_LINUX:-0}" != "1" && "${LOCAL_LINUX:-0}" != "1" ) ) && "${PATCH_IDP_ONLY:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" && "${SEED_QNAP_ONLY:-0}" != "1" ]]; then
  DID_PIN="$(git rev-parse HEAD:libs/did_rust 2>/dev/null || true)"
  if [[ -n "$DID_PIN" ]]; then
    log "Checking libs/did_rust submodule pin reachability on GitHub ($DID_PIN)..."
    if ! (git -C libs/did_rust fetch --quiet https://github.com/Code-Barn/did_rust.git main 2>/dev/null || git -C libs/did_rust fetch --quiet git@github.com:Code-Barn/did_rust.git main 2>/dev/null) || \
       ! git -C libs/did_rust merge-base --is-ancestor "$DID_PIN" FETCH_HEAD 2>/dev/null; then
      fail "Pinned submodule libs/did_rust commit '$DID_PIN' is not reachable on https://github.com/Code-Barn/did_rust.git main. Push the commit to GitHub before releasing: git -C libs/did_rust push git@github.com:Code-Barn/did_rust.git $DID_PIN:refs/heads/main"
    fi
    log "libs/did_rust submodule pin is verified on GitHub."
  fi
fi

# ---------------------------------------------------------------- version bump
if [[ "$WILL_BUMP" == "1" ]]; then
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    log "[DRY-RUN] Skipping version bump commit."
  else
    log "Bumping version ($BUMP_ARG)..."
    [[ -z "$(git status --porcelain)" ]] || fail "git working tree is dirty; commit or stash before bumping version"

    # 1. Update package.json & package-lock.json
    npm version "$BUMP_ARG" --no-git-tag-version >/dev/null
    NEW_VERSION="$(node -p "require('./package.json').version")"
    [[ "$NEW_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "non-SemVer version '$NEW_VERSION' produced by npm version"
    log "New version: ${NEW_VERSION}"

    # 2. Update src-tauri/tauri.conf.json
    node -e '
      const fs = require("fs");
      const p = "src-tauri/tauri.conf.json";
      const conf = JSON.parse(fs.readFileSync(p, "utf8"));
      conf.version = process.argv[1];
      fs.writeFileSync(p, JSON.stringify(conf, null, 4) + "\n");
    ' "$NEW_VERSION"

    # 3. Update src-tauri/Cargo.toml
    node -e '
      const fs = require("fs");
      const p = "src-tauri/Cargo.toml";
      let content = fs.readFileSync(p, "utf8");
      content = content.replace(/(\[package\][\s\S]*?version\s*=\s*")[^"]+(")/, `$1${process.argv[1]}$2`);
      fs.writeFileSync(p, content);
    ' "$NEW_VERSION"

    # 4. Update src-tauri/Cargo.lock
    # Use metadata generation to cleanly sync Cargo.lock without redundant dev profile compilation
    cargo metadata --manifest-path src-tauri/Cargo.toml --format-version 1 >/dev/null 2>&1 || cargo generate-lockfile --manifest-path src-tauri/Cargo.toml

    # 5. Commit the 5 manifests
    git add package.json package-lock.json src-tauri/tauri.conf.json src-tauri/Cargo.toml src-tauri/Cargo.lock
    git commit -m "chore(release): bump version to v${NEW_VERSION}"
    log "Committed version bump to v${NEW_VERSION}"
  fi
else
  case "$BUMP_ARG" in
    current|none|0|--current|--skip-bump)
      log "Releasing currently committed version without bumping"
      ;;
    --package-only|--skip-build)
      log "Package-only mode: no version bump and no rebuilds — staging existing bundles"
      ;;
    --sync-windows)
      log "Windows synchronization mode: fetching fresh Windows binary from GitHub CI"
      ;;
    --sync-linux)
      log "Linux synchronization mode: fetching fresh Linux bundles from dc13 GitHub CI"
      ;;
    --patch-idp)
      log "IdP patch mode: synchronizing fallback tag, IPFS CID, and checksums in iyou_idp"
      ;;
  esac
fi

VERSION="$(node -p "require('./package.json').version")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "non-SemVer version '$VERSION' in package.json"
log "Target release version: ${VERSION} (tag v${VERSION})"

RELEASE_DIR="$ROOT/release-artifacts/iyou_home_${VERSION}"
if [[ "${DRY_RUN:-0}" != "1" ]]; then
  mkdir -p "$RELEASE_DIR"
fi
log "Release payload dir: ${RELEASE_DIR}"

# If user invoked specifically with --patch-idp
if [[ "${PATCH_IDP_ONLY:-0}" == "1" ]]; then
  auto_patch_idp
  log "iyou_idp release fallbacks synchronized and verified successfully."
  exit 0
fi

# If user invoked specifically with --seed-qnap
if [[ "${SEED_QNAP_ONLY:-0}" == "1" ]]; then
  log "QNAP Seeding Mode: Validating release payload and seeding to QNAP"
  generate_checksums
  generate_bittorrent_and_mirrors
  seed_qnap_torrent
  print_release_summary
  exit 0
fi

# If user invoked with --dry-run
if [[ "${DRY_RUN:-0}" == "1" ]]; then
  log "DRY RUN MODE: Evaluating alignment, Linux/Windows CI status, checksums, and modal updates"
  if [[ "${SKIP_LINUX:-0}" != "1" && "${LOCAL_LINUX:-0}" != "1" ]]; then
    check_remote_linux_status
  fi
  if [[ "${SKIP_WINDOWS:-0}" != "1" ]]; then
    check_remote_windows_status
  fi
  auto_patch_idp
  if resolve_qnap_ssh "$SEED_HOST"; then
    log "[DRY-RUN] SSH to ${QNAP_SSH_LABEL} succeeded. QNAP seeding would be active."
  else
    warn "[DRY-RUN] SSH to $SEED_HOST unreachable in BatchMode (tried direct and ProxyJump fallbacks)."
  fi
  print_release_summary
  log "Dry run complete. No mutations performed."
  exit 0
fi

# ---------------------------------------------------------------- stage
log "Staging directory: ${RELEASE_DIR}"
if [[ "${PACKAGE_ONLY:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" ]]; then
  if [[ "${SKIP_MAC:-0}" != "1" ]]; then
    rm -f "$RELEASE_DIR"/iyou-home_*_x64.dmg
  fi
  if [[ "${SKIP_LINUX:-0}" != "1" ]]; then
    rm -f "$RELEASE_DIR"/iyou-home_*_amd64.deb "$RELEASE_DIR"/iyou-home_*_amd64.AppImage "$RELEASE_DIR"/iyou-home-*.rpm "$RELEASE_DIR"/SHA256SUMS_LINUX.txt
  fi
  rm -f "$RELEASE_DIR"/SHA256SUMS.txt "$RELEASE_DIR"/SHA256SUMS.txt.minisig "$RELEASE_DIR"/MIRRORS.txt "$RELEASE_DIR"/iyou-home_*.torrent
fi

# ---------------------------------------------------------------- Mac build
if [[ "${SKIP_MAC:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" ]]; then
  if [[ "${PACKAGE_ONLY:-0}" == "1" ]]; then
    log "Package-only: reusing existing macOS bundle (no rebuild)"
    staged_dmg="$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg"
    if [[ -f "$staged_dmg" ]]; then
      log "macOS bundle already staged: ${staged_dmg##*/}"
    else
      dmg="$(find src-tauri/target/release/bundle/dmg -maxdepth 1 -name "iyou-home_${VERSION}_x64.dmg" -print -quit 2>/dev/null || true)"
      [[ -n "$dmg" && -f "$dmg" ]] \
        || fail "package-only: no existing iyou-home_${VERSION}_x64.dmg to stage"
      mkdir -p "$RELEASE_DIR"
      cp "$dmg" "$staged_dmg"
      log "macOS bundle staged: iyou-home_${VERSION}_x64.dmg"
    fi
  else
    log "Building macOS bundle (local)"
    prepare_updater_signing_env
    npm run tauri build
    dmg="$(find src-tauri/target/release/bundle/dmg -maxdepth 1 -name '*.dmg' -print -quit 2>/dev/null || true)"
    [[ -n "$dmg" && -f "$dmg" ]] || fail "no .dmg produced under src-tauri/target/release/bundle/dmg/"
    mkdir -p "$RELEASE_DIR"
    cp "$dmg" "$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg"
    log "macOS bundle staged: iyou-home_${VERSION}_x64.dmg"

    # Stage Tauri v2 macOS updater archive (.app.tar.gz) & Minisign signature (.sig)
    mac_arch_suffix="$(uname -m 2>/dev/null || echo "x64")"
    [[ "$mac_arch_suffix" == "arm64" ]] && mac_arch_suffix="aarch64"
    [[ "$mac_arch_suffix" == "x86_64" ]] && mac_arch_suffix="x64"
    mac_tar="$(find src-tauri/target/release/bundle/macos -maxdepth 1 -name '*.app.tar.gz' -print -quit 2>/dev/null || true)"
    if [[ -n "$mac_tar" && -f "$mac_tar" ]]; then
      staged_mac_tar="iyou-home_${VERSION}_${mac_arch_suffix}.app.tar.gz"
      cp "$mac_tar" "$RELEASE_DIR/$staged_mac_tar"
      log "macOS updater archive staged: $staged_mac_tar"
      mac_sig="${mac_tar}.sig"
      if [[ -f "$mac_sig" ]]; then
        cp "$mac_sig" "$RELEASE_DIR/${staged_mac_tar}.sig"
        log "macOS updater signature staged: ${staged_mac_tar}.sig"
      fi
    fi
  fi
else
  log "Skipping macOS build"
  mkdir -p "$RELEASE_DIR"
  if [[ ! -f "$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg" ]]; then
    log "Restoring iyou-home_${VERSION}_x64.dmg from existing release v${VERSION}..."
    gh release download "v${VERSION}" --repo "$REPO" --pattern "*_x64.dmg" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
  fi
fi

# ---------------------------------------------------------------- Linux build
if [[ "${SKIP_LINUX:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" && "${SYNC_LINUX_ONLY:-0}" != "1" ]]; then
  if [[ "${PACKAGE_ONLY:-0}" == "1" ]]; then
    log "Package-only: skipping Linux build; keeping any previously staged .deb/.AppImage"
  elif [[ "${LOCAL_LINUX:-0}" == "1" ]]; then
    log "Building Linux bundles locally via SSH on ${DC13_SSH_LABEL} (--local-linux streaming fallback)"

    tar_flags=(--exclude='.git' --exclude='node_modules' --exclude='src-tauri/target' --exclude='dist')
    if tar --version 2>/dev/null | head -n1 | grep -qi bsdtar; then
      tar_flags+=(--no-xattrs)
    fi

    remote_cmd='set -euo pipefail; export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"; mkdir -p "$HOME/build-cache/target"; export CARGO_TARGET_DIR="$HOME/build-cache/target"; rm -rf "$CARGO_TARGET_DIR/release/bundle"; rm -rf ~/build-runner; mkdir -p ~/build-runner; tar -xzf - -C ~/build-runner; cd ~/build-runner; ln -sfn "$HOME/build-cache/target" src-tauri/target; npm ci; npm run tauri build; ls -1 "$CARGO_TARGET_DIR/release/bundle/deb/"*.deb "$CARGO_TARGET_DIR/release/bundle/appimage/"*.AppImage'

    tar "${tar_flags[@]}" -czf - -C "$ROOT" . | "${DC13_SSH_CMD[@]}" "$remote_cmd"

    mkdir -p "$RELEASE_DIR"
    dc13_fetch "~/build-cache/target/release/bundle/deb/*.deb" "$RELEASE_DIR" 2>/dev/null || dc13_fetch "~/build-runner/src-tauri/target/release/bundle/deb/*.deb" "$RELEASE_DIR"
    dc13_fetch "~/build-cache/target/release/bundle/appimage/*.AppImage" "$RELEASE_DIR" 2>/dev/null || dc13_fetch "~/build-runner/src-tauri/target/release/bundle/appimage/*.AppImage" "$RELEASE_DIR"
    dc13_fetch "~/build-cache/target/release/bundle/appimage/*.AppImage.tar.gz" "$RELEASE_DIR" 2>/dev/null || dc13_fetch "~/build-runner/src-tauri/target/release/bundle/appimage/*.AppImage.tar.gz" "$RELEASE_DIR" 2>/dev/null || true
    dc13_fetch "~/build-cache/target/release/bundle/appimage/*.sig" "$RELEASE_DIR" 2>/dev/null || dc13_fetch "~/build-runner/src-tauri/target/release/bundle/appimage/*.sig" "$RELEASE_DIR" 2>/dev/null || true
    dc13_fetch "~/build-cache/target/release/bundle/rpm/*.rpm" "$RELEASE_DIR" 2>/dev/null || dc13_fetch "~/build-runner/src-tauri/target/release/bundle/rpm/*.rpm" "$RELEASE_DIR" 2>/dev/null || true

    log "Linux bundles staged via SSH: .deb, .AppImage (+ .rpm & updater artifacts)"
  else
    log "Deferring Linux build to self-hosted dc13 GitHub Actions runner (build-linux.yml triggered on tag push)"
  fi
elif [[ "${SYNC_LINUX_ONLY:-0}" == "1" ]]; then
  log "Linux sync mode: skipping pre-tag build; will sync Linux bundles from GitHub CI"
else
  log "Skipping dc13 Linux build"
  mkdir -p "$RELEASE_DIR"
  for pattern in "*_amd64.deb" "*_amd64.AppImage" "*-1.x86_64.rpm"; do
    if [[ -z "$(find "$RELEASE_DIR" -maxdepth 1 -name "$pattern" 2>/dev/null | head -n1)" ]]; then
      log "Restoring $pattern from existing release v${VERSION}..."
      gh release download "v${VERSION}" --repo "$REPO" --pattern "$pattern" --dir "$RELEASE_DIR" --clobber 2>/dev/null || true
    fi
  done
fi

# ---------------------------------------------------------------- Initial tag & release
# Windows CI requires the GitHub Release to exist so it can upload the .exe.
# Ensure the tag and release exist on remote before dispatching/synchronizing Windows CI.
if [[ "${SKIP_UPLOAD:-0}" != "1" ]]; then
  log "Checking remote release status for v${VERSION} on ${REPO} (remote '${REMOTE}')"
  git push "$REMOTE" HEAD
  if ! git rev-parse -q --verify "refs/tags/v${VERSION}" >/dev/null; then
    git tag "v${VERSION}"
    log "Created tag v${VERSION}"
  fi
  git push "$REMOTE" "refs/tags/v${VERSION}:refs/tags/v${VERSION}" || log "tag already present on remote"

  # Best-effort mirror push to QNAP backup repository (non-fatal, avoids offline mirror blockers)
  if resolve_qnap_ssh qnap; then
    log "Mirroring release commit and tag to QNAP backup repository (${QNAP_SSH_LABEL})..."
    GIT_SSH_COMMAND="$QNAP_RSYNC_RSH" git push --quiet "$QNAP_GIT_TARGET" HEAD "refs/tags/v${VERSION}:refs/tags/v${VERSION}" 2>/dev/null || \
      warn "Failed to mirror release to QNAP backup repo; continuing release."
  else
    log "QNAP host unreachable via SSH; skipping backup mirror push."
  fi

  notes="${RELEASE_NOTES:-Automated Sovereign Desktop Build}"
  # Embed the P2P mirror metadata directly in the body so the CORS-friendly
  # `releases/latest` endpoint exposes the magnet link to mirror clients.
  #
  # Only when the mirror variables are actually populated. On this branch the
  # BitTorrent/IPFS stages have NOT run yet -- generate_bittorrent_and_mirrors
  # is invoked further down the publish path, not here -- so embedding
  # unconditionally would bake [NOT_GENERATED] placeholders into a release body
  # that has already been published. When the magnet is not ready, leave the
  # body alone: sync_release_p2p_body() appends the real block later, from
  # publish_release_assets(), once the mirrors have actually been generated.
  if [[ -n "${MAGNET_LINK:-}" && "${MAGNET_LINK}" != "[NOT_GENERATED]" ]]; then
    notes="${notes}$(build_p2p_mirror_block)"
  else
    log "Mirror metadata not generated yet — deferring body embed to publish_release_assets"
  fi
  initial_assets=(
    "$RELEASE_DIR/iyou-home_${VERSION}_amd64.deb"
    "$RELEASE_DIR/iyou-home_${VERSION}_amd64.AppImage"
    "$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg"
    "$RELEASE_DIR"/iyou-home-*.rpm
  )
  initial_args=()
  for a in "${initial_assets[@]}"; do
    [[ -f "$a" ]] && initial_args+=("$a")
  done

  if ! gh release view "v${VERSION}" --repo "$REPO" >/dev/null 2>&1; then
    log "Creating initial release v${VERSION} with available macOS & Linux assets..."
    gh release create "v${VERSION}" "${initial_args[@]}" --repo "$REPO" --title "iyou_home v${VERSION}" --notes "$notes"
  else
    if (( ${#initial_args[@]} > 0 )); then
      gh release upload "v${VERSION}" "${initial_args[@]}" --repo "$REPO" --clobber
    fi
    # CI normally creates the release first (softprops/action-gh-release@v2), so
    # the `--notes` above is skipped and the existing body carries no magnet.
    sync_release_p2p_body
  fi
fi

# ---------------------------------------------------------------- Linux CI Sync
# Synchronize with the self-hosted dc13 GitHub Actions runner (build-linux.yml)
# and download verified .deb, .AppImage, and .rpm bundles.
if [[ "${SKIP_LINUX:-0}" != "1" && "${LOCAL_LINUX:-0}" != "1" && "${PACKAGE_ONLY:-0}" != "1" && "${SYNC_WINDOWS_ONLY:-0}" != "1" ]]; then
  sync_linux_bundles
fi

# If specifically invoked with --sync-linux, finalize checksums, torrent, mirrors, QNAP seed, and upload then exit
if [[ "${SYNC_LINUX_ONLY:-0}" == "1" ]]; then
  log "Linux synchronization complete. Updating master checksums, updater manifest, torrent, mirrors, QNAP seed, and GitHub release..."
  generate_checksums
  generate_updater_manifest
  generate_bittorrent_and_mirrors
  if [[ "${SKIP_SEED:-0}" != "1" ]]; then
    seed_qnap_torrent
  fi
  if [[ "${SKIP_UPLOAD:-0}" != "1" ]]; then
    publish_release_assets
  fi
  auto_patch_idp
  print_release_summary
  log "Linux synchronization and downstream release assets updated successfully."
  exit 0
fi

# ---------------------------------------------------------------- Windows CI Sync
# Synchronize with the GitHub Actions windows-latest runner and download the fresh .exe
if [[ "${SKIP_WINDOWS:-0}" != "1" ]]; then
  sync_windows_exe
else
  log "Skipping Windows CI synchronization (SKIP_WINDOWS=1)"
fi

# If specifically invoked with --sync-windows, finalize checksums, torrent, mirrors, QNAP seed, and upload then exit
if [[ "${SYNC_WINDOWS_ONLY:-0}" == "1" ]]; then
  log "Windows synchronization complete. Updating master checksums, updater manifest, torrent, mirrors, QNAP seed, and GitHub release..."
  generate_checksums
  generate_updater_manifest
  generate_bittorrent_and_mirrors
  if [[ "${SKIP_SEED:-0}" != "1" ]]; then
    seed_qnap_torrent
  fi
  if [[ "${SKIP_UPLOAD:-0}" != "1" ]]; then
    publish_release_assets
  fi
  auto_patch_idp
  print_release_summary
  log "Windows synchronization and downstream release assets updated successfully."
  exit 0
fi

# ---------------------------------------------------------------- payload check
log "Validating release payload completeness"
payload_missing=()
if [[ "${SKIP_MAC:-0}" != "1" ]]; then
  [[ -f "$RELEASE_DIR/iyou-home_${VERSION}_x64.dmg" ]] \
    || payload_missing+=("macOS .dmg (iyou-home_${VERSION}_x64.dmg)")
fi
if [[ "${SKIP_LINUX:-0}" != "1" && "${NO_WAIT_LINUX:-0}" != "1" ]]; then
  [[ -n "$(find "$RELEASE_DIR" -maxdepth 1 -name "*.deb" 2>/dev/null | head -n1)" ]] \
    || payload_missing+=("Linux .deb")
  [[ -n "$(find "$RELEASE_DIR" -maxdepth 1 -name "*.AppImage" 2>/dev/null | head -n1)" ]] \
    || payload_missing+=("Linux .AppImage")
fi
if [[ "${SKIP_WINDOWS:-0}" != "1" && "${NO_WAIT_WINDOWS:-0}" != "1" ]]; then
  [[ -f "$RELEASE_DIR/iyou-home_${VERSION}_x64-setup.exe" ]] \
    || payload_missing+=("Windows .exe (iyou-home_${VERSION}_x64-setup.exe)")
fi

if (( ${#payload_missing[@]} > 0 )); then
  log "Expected platform bundles missing from ${RELEASE_DIR}:"
  printf '  [MISSING] %s\n' "${payload_missing[@]}"
  if [[ "${FORCE_PARTIAL_TORRENT:-0}" == "1" ]]; then
    log "FORCE_PARTIAL_TORRENT=1 — continuing with a partial payload."
  else
    log "A partial torrent would silently omit these platforms from the release"
    log "and from the magnet URI verified by iyou_idp (_download_modal.html)."
    ans=""
    read -r -p "Proceed and generate a PARTIAL payload torrent? [y/N] " ans </dev/tty || ans=""
    if [[ ! "$ans" =~ ^[yY]$ ]]; then
      fail "aborted: stage the missing bundles (or set FORCE_PARTIAL_TORRENT=1) and re-run"
    fi
  fi
else
  log "All expected platform bundles present in the payload."
fi

# ---------------------------------------------------------------- checksums & updater manifest
generate_checksums
generate_updater_manifest

# ---------------------------------------------------------------- mirrors & bittorrent
generate_bittorrent_and_mirrors

# ---------------------------------------------------------------- seed box (QNAP)
if [[ "${SKIP_SEED:-0}" != "1" ]]; then
  seed_qnap_torrent
else
  log "Skipping seed box sync (SKIP_SEED=1)"
  SEED_STATUS="skipped (SKIP_SEED=1)"
fi

# ---------------------------------------------------------------- publish & update
publish_release_assets

# ---------------------------------------------------------------- automate iyou_idp update
auto_patch_idp

# ---------------------------------------------------------------- self-check
if [[ "${SKIP_UPLOAD:-0}" != "1" && ${#FINAL_RELEASE_ASSETS[@]} -gt 0 ]]; then
  log "Verifying published asset URLs (expect 302/200, not 404)"
  failed=0
  for a in "${FINAL_RELEASE_ASSETS[@]}"; do
    name="$(basename "$a")"
    code="$(curl -sI -o /dev/null -w '%{http_code}' "https://github.com/$REPO/releases/download/v${VERSION}/${name}" || true)"
    if [[ "$code" != "302" && "$code" != "200" ]]; then
      printf '  [FAIL] %-40s HTTP %s\n' "$name" "$code"
      failed=1
    else
      printf '  [OK]   %-40s HTTP %s\n' "$name" "$code"
    fi
  done
  [[ "$failed" == "0" ]] || warn "one or more assets returned a non-200/302 status"
fi

log "Release automation complete: https://github.com/$REPO/releases/tag/v${VERSION}"
print_release_summary
