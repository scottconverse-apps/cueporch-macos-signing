#!/bin/bash
# Verify the already signed, notarized and stapled CuePorch Apple Silicon package on a clean runner:
# exact downloaded bytes, stapling and Gatekeeper, one fresh install, installed identity, and a real
# headless launch of the installed application with its own service health endpoint.
set -e -o pipefail
export LC_ALL=C

EXPECTED_SHA256="e955b4634d5c39590f0be8cf1368dc4a17ffba2bcb74d2d1def9ea30a829d0a8"
EXPECTED_BYTES="65017787"
EXPECTED_VERSION="0.3.0"
EXPECTED_MACHO_COUNT="100"
PKG_BASENAME="CuePorch-0.3.0-macOS-arm64.pkg"
PKG_IDENTIFIER="org.forkcommons.cueporch"
APP_IDENTITY="Developer ID Application: SCOTT GREGORY CONVERSE (NMXX76RGFN)"
INSTALLER_IDENTITY="Developer ID Installer: SCOTT GREGORY CONVERSE (NMXX76RGFN)"
APP="/Applications/CuePorch.app"
DESKTOP_PORT="19017"
ARTIFACT_ID="15822157936"
ARTIFACT_NAME="CuePorch-0.3.0-macOS-arm64-signed"
SOURCE_RUN_ID="47295647530"
EXPECTED_ARTIFACT_DIGEST="sha256:f58861535b72a0bedf55f42a877c8668452906f378eaf1609ecfcd8f320bfb27"
EXPECTED_ARTIFACT_BYTES="64822610"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

: "${ARTIFACT_DIR:?ARTIFACT_DIR is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"

PKG="$ARTIFACT_DIR/$PKG_BASENAME"
SUM_FILE="$ARTIFACT_DIR/SHA256SUMS.txt"

WORK="$(mktemp -d "$RUNNER_TEMP/cueporch-install-verify.XXXXXX")"
DATA="$RUNNER_TEMP/cueporch-data"
LAUNCHER_PID=""
INSTALLED_MACHO_VERIFIED=0

cleanup() {
  set +e
  if [ -n "$LAUNCHER_PID" ] && kill -0 "$LAUNCHER_PID" 2>/dev/null; then
    kill "$LAUNCHER_PID" 2>/dev/null
  fi
  pkill -f 'cueporch-service' 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

is_macho_runtime() {
  local f="${1-}"
  local magic
  [ -n "$f" ] && [ -f "$f" ] || return 1
  magic=$(/usr/bin/od -An -tx1 -N4 -v "$f" 2>/dev/null | /usr/bin/tr -d '[:space:]')
  case "$magic" in
    feedface|cefaedfe|feedfacf|cffaedfe|cafebabe|bebafeca|cafebabf|bfbafeca) ;;
    *) return 1 ;;
  esac
  /usr/bin/otool -hv "$f" 2>/dev/null | /usr/bin/awk '$5 ~ /^(EXECUTE|DYLIB|BUNDLE)$/ { f=1 } END { exit f ? 0 : 1 }'
}

verify_signature() {
  local path="$1"
  local info
  /usr/bin/codesign --verify --strict --verbose=2 "$path" >/dev/null 2>&1 || fail "codesign verify failed: $path"
  info="$(/usr/bin/codesign -dv --verbose=4 "$path" 2>&1)"
  printf '%s' "$info" | grep -F -- "Authority=$APP_IDENTITY" >/dev/null || fail "wrong signing authority: $path"
  printf '%s' "$info" | grep -F -- "TeamIdentifier=NMXX76RGFN" >/dev/null || fail "missing team identifier: $path"
  printf '%s' "$info" | grep -F -- "Timestamp=" >/dev/null || fail "missing timestamp: $path"
  printf '%s' "$info" | grep -F -- "flags=0x10000(runtime)" >/dev/null || fail "hardened runtime missing: $path"
}

count_macho() {
  local root="$1" file_path count=0
  while IFS= read -r -d '' file_path; do
    if is_macho_runtime "$file_path"; then
      count=$((count + 1))
    fi
  done < <(find "$root" -type f -print0)
  MACHO_COUNT="$count"
}

tree_hash() {
  local root="$1"
  ( cd "$root" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 /usr/bin/shasum -a 256 | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}' )
}

link_list() {
  local root="$1"
  ( cd "$root" && find . -type l | LC_ALL=C sort | while IFS= read -r link; do printf '%s -> %s\n' "$link" "$(readlink "$link")"; done )
}

# 1. The downloaded bytes must be the exact package the signing run verified, not whatever the
#    artifact now holds.
[ "$(/usr/bin/uname -m)" = "arm64" ] || fail "expected an Apple Silicon runner"
[ -d "$ARTIFACT_DIR" ] || fail "artifact directory missing: $ARTIFACT_DIR"
[ -f "$PKG" ] || fail "downloaded package missing: $PKG"
[ -f "$SUM_FILE" ] || fail "downloaded SHA256SUMS.txt missing"

: "${GITHUB_TOKEN:?GITHUB_TOKEN is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
ARTIFACT_RECORD="$(/usr/bin/curl -sS -f -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$ARTIFACT_ID")" || fail "could not read artifact record $ARTIFACT_ID"
jq -e --arg name "$ARTIFACT_NAME" --argjson run "$SOURCE_RUN_ID" --arg digest "$EXPECTED_ARTIFACT_DIGEST" --argjson bytes "$EXPECTED_ARTIFACT_BYTES" \
  '.name == $name and .workflow_run.id == $run and .digest == $digest and .size_in_bytes == $bytes and .expired == false' \
  <<< "$ARTIFACT_RECORD" >/dev/null || fail "artifact $ARTIFACT_ID is not the pinned verification target"

[ "$(/usr/bin/stat -f %z "$PKG")" = "$EXPECTED_BYTES" ] || fail "downloaded byte count is not the verified package"
[ "$(/usr/bin/shasum -a 256 "$PKG" | /usr/bin/awk '{print $1}')" = "$EXPECTED_SHA256" ] || fail "downloaded SHA-256 is not the verified package"
grep -Fxq "$EXPECTED_SHA256  $PKG_BASENAME" "$SUM_FILE" || fail "SHA256SUMS.txt does not name the verified package"

# 2. Stapling, package signature and Gatekeeper for the package.
STAPLER_OUTPUT="$(/usr/bin/xcrun stapler validate "$PKG" 2>&1)" || { printf '%s\n' "$STAPLER_OUTPUT" >&2; fail "stapler validate failed"; }
PKG_SIG_OUTPUT="$(/usr/sbin/pkgutil --check-signature "$PKG" 2>&1)" || { printf '%s\n' "$PKG_SIG_OUTPUT" >&2; fail "pkgutil --check-signature failed"; }
printf '%s' "$PKG_SIG_OUTPUT" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "package signature is not the expected Installer identity"
printf '%s' "$PKG_SIG_OUTPUT" | grep -F -- "Notarization: trusted by the Apple notary service" >/dev/null || fail "package is not recorded as notarized"
set +e
SPCTL_PKG_OUTPUT="$(/usr/sbin/spctl -a -vvv -t install "$PKG" 2>&1)"
SPCTL_PKG_RC=$?
set -e
[ "$SPCTL_PKG_RC" -eq 0 ] || fail "spctl install assessment failed: $SPCTL_PKG_OUTPUT"
printf '%s' "$SPCTL_PKG_OUTPUT" | grep -F -- "source=Notarized Developer ID" >/dev/null || fail "spctl source is not Notarized Developer ID"

# 3. The runner must be clean before the one install.
[ ! -e "$APP" ] || fail "$APP already exists; this is not a fresh runner"
if /usr/sbin/pkgutil --pkg-info "$PKG_IDENTIFIER" >/dev/null 2>&1; then
  fail "package $PKG_IDENTIFIER is already installed; this is not a fresh runner"
fi

# 4. The packaged payload is what has to end up in /Applications.
/usr/sbin/pkgutil --expand-full "$PKG" "$WORK/payload"
PAYLOAD_APP="$WORK/payload/Payload/Applications/CuePorch.app"
[ -d "$PAYLOAD_APP" ] || fail "packaged payload has no CuePorch.app"
[ -x "$PAYLOAD_APP/Contents/MacOS/CuePorch" ] || fail "packaged launcher is not executable"
PAYLOAD_TREE_SHA256="$(tree_hash "$PAYLOAD_APP")"
PAYLOAD_LINKS="$(link_list "$PAYLOAD_APP")"
PAYLOAD_FILE_COUNT="$(find "$PAYLOAD_APP" -type f | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
count_macho "$PAYLOAD_APP"
PAYLOAD_MACHO_COUNT="$MACHO_COUNT"
[ "$PAYLOAD_MACHO_COUNT" = "$EXPECTED_MACHO_COUNT" ] || fail "packaged payload holds $PAYLOAD_MACHO_COUNT Mach-O files, expected $EXPECTED_MACHO_COUNT"

# 5. One install, through the native installer.
INSTALL_OUTPUT="$(/usr/bin/sudo /usr/sbin/installer -pkg "$PKG" -target / 2>&1)" || { printf '%s\n' "$INSTALL_OUTPUT" >&2; fail "installer failed"; }
printf '%s\n' "$INSTALL_OUTPUT"
[ -d "$APP" ] || fail "installer did not create $APP"

PKG_INFO="$(/usr/sbin/pkgutil --pkg-info "$PKG_IDENTIFIER")" || fail "no package receipt after install"
printf '%s\n' "$PKG_INFO"
printf '%s' "$PKG_INFO" | grep -Fxq "version: $EXPECTED_VERSION" || fail "installed package version is not $EXPECTED_VERSION"
printf '%s' "$PKG_INFO" | grep -Fxq "volume: /" || fail "installed package volume is not /"
# pkgutil reports the receipt install location relative to the boot volume, so a package
# installed at the filesystem root prints an empty value rather than "/".
PKG_LOCATION="$(printf '%s' "$PKG_INFO" | /usr/bin/awk '/^location: /{sub(/^location: /, ""); print}')"
[ -z "$PKG_LOCATION" ] || [ "$PKG_LOCATION" = "/" ] || fail "installed package location is not the filesystem root: $PKG_LOCATION"

# 6. Installed application identity.
[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$APP/Contents/Info.plist")" = "$PKG_IDENTIFIER" ] || fail "installed bundle identifier mismatch"
[ "$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$APP/Contents/Info.plist")" = "$EXPECTED_VERSION" ] || fail "installed bundle version mismatch"
[ -x "$APP/Contents/MacOS/CuePorch" ] || fail "installed launcher is not executable"
[ -x "$APP/Contents/Resources/service/cueporch-service" ] || fail "installed service binary is not executable"

INSTALLED_TREE_SHA256="$(tree_hash "$APP")"
INSTALLED_LINKS="$(link_list "$APP")"
INSTALLED_FILE_COUNT="$(find "$APP" -type f | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
[ "$INSTALLED_TREE_SHA256" = "$PAYLOAD_TREE_SHA256" ] || fail "installed application content differs from the packaged payload"
[ "$INSTALLED_FILE_COUNT" = "$PAYLOAD_FILE_COUNT" ] || fail "installed application file count differs from the packaged payload"
[ "$INSTALLED_LINKS" = "$PAYLOAD_LINKS" ] || fail "installed application symlinks differ from the packaged payload"

/usr/bin/codesign --verify --strict --verbose=2 "$APP" >/dev/null 2>&1 || fail "installed app fails strict codesign verification"
APP_DV="$(/usr/bin/codesign -dv --verbose=4 "$APP" 2>&1)"
printf '%s' "$APP_DV" | grep -F -- "Authority=$APP_IDENTITY" >/dev/null || fail "installed app has the wrong signing authority"
printf '%s' "$APP_DV" | grep -F -- "TeamIdentifier=NMXX76RGFN" >/dev/null || fail "installed app has no team identifier"

while IFS= read -r -d '' installed_file; do
  if is_macho_runtime "$installed_file"; then
    verify_signature "$installed_file"
    INSTALLED_MACHO_VERIFIED=$((INSTALLED_MACHO_VERIFIED + 1))
  fi
done < <(find "$APP" -type f -print0)
[ "$INSTALLED_MACHO_VERIFIED" = "$EXPECTED_MACHO_COUNT" ] || fail "verified $INSTALLED_MACHO_VERIFIED installed Mach-O files, expected $EXPECTED_MACHO_COUNT"

set +e
SPCTL_APP_OUTPUT="$(/usr/sbin/spctl -a -vvv "$APP" 2>&1)"
SPCTL_APP_RC=$?
set -e

# 7. Launch the installed application in its documented headless mode and use its own API.
rm -rf "$DATA"
export CUEPORCH_DESKTOP_PORT="$DESKTOP_PORT"
"$APP/Contents/MacOS/CuePorch" --headless --data "$DATA" > "$WORK/launcher.out" 2> "$WORK/launcher.err" &
LAUNCHER_PID=$!

SESSION=""
for _ in $(/usr/bin/seq 1 120); do
  if [ -f "$DATA/desktop-session.json" ]; then
    SESSION="$DATA/desktop-session.json"
    break
  fi
  if ! kill -0 "$LAUNCHER_PID" 2>/dev/null; then
    break
  fi
  sleep 1
done
if [ -z "$SESSION" ]; then
  printf '%s\n' "launcher stderr:" >&2
  cat "$WORK/launcher.err" >&2 || true
  printf '%s\n' "service log:" >&2
  cat "$DATA/service.log" >&2 || true
  fail "installed application did not open a desktop session"
fi

SESSION_URL="$(jq -er '.url' "$SESSION")" || fail "desktop session has no url"
[[ "$SESSION_URL" == "http://127.0.0.1:$DESKTOP_PORT/desktop#"* ]] || fail "unexpected desktop session url: $SESSION_URL"
TOKEN="${SESSION_URL##*#}"
BASE="http://127.0.0.1:$DESKTOP_PORT"

DESKTOP_CODE="$(/usr/bin/curl -sS -o "$WORK/desktop.html" -w '%{http_code}' "$BASE/desktop")"
[ "$DESKTOP_CODE" = "200" ] || fail "desktop page returned HTTP $DESKTOP_CODE"
grep -qi '<!doctype html' "$WORK/desktop.html" || fail "desktop page is not HTML"
DESKTOP_BYTES="$(/usr/bin/stat -f %z "$WORK/desktop.html")"
[ "$DESKTOP_BYTES" -gt 200 ] || fail "desktop page is unexpectedly small: $DESKTOP_BYTES bytes"

STATUS_CODE="$(/usr/bin/curl -sS -o "$WORK/status.json" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE/desktop/api/status")"
[ "$STATUS_CODE" = "200" ] || fail "desktop status returned HTTP $STATUS_CODE"
jq -e '.institution == null and (.data | type == "string" and endswith("/cueporch-data"))' "$WORK/status.json" >/dev/null \
  || fail "unexpected fresh workspace status: $(cat "$WORK/status.json")"
STATUS_JSON="$(cat "$WORK/status.json")"

sleep 2
SECOND_CODE="$(/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE/desktop/api/status")"
[ "$SECOND_CODE" = "200" ] || fail "desktop status stopped answering: HTTP $SECOND_CODE"
SERVICE_PIDS="$(pgrep -f "cueporch-service --data" | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ $//')"
[ -n "$SERVICE_PIDS" ] || fail "installed service process is not running"

QUIT_CODE="$(/usr/bin/curl -sS -o "$WORK/quit.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" "$BASE/desktop/api/quit")"
[ "$QUIT_CODE" = "200" ] || fail "desktop quit returned HTTP $QUIT_CODE"

LAUNCHER_RC=""
for _ in $(/usr/bin/seq 1 60); do
  if ! kill -0 "$LAUNCHER_PID" 2>/dev/null; then
    break
  fi
  sleep 1
done
set +e
wait "$LAUNCHER_PID"
LAUNCHER_RC=$?
set -e
LAUNCHER_PID=""
[ "$LAUNCHER_RC" = "0" ] || fail "installed launcher exited with status $LAUNCHER_RC"
SERVICE_LOG_TAIL="$(/usr/bin/tail -n 5 "$DATA/service.log" 2>/dev/null || true)"

printf 'DOWNLOADED_SHA256=%s\nDOWNLOADED_BYTES=%s\nSTAPLER=%s\nPKG_SIG=%s\nSPCTL_PKG=%s\nSPCTL_APP_RC=%s\nSPCTL_APP=%s\nPAYLOAD_TREE_SHA256=%s\nINSTALLED_TREE_SHA256=%s\nFILE_COUNT=%s\nPAYLOAD_MACHO_COUNT=%s\nINSTALLED_MACHO_VERIFIED=%s\nSESSION_URL=%s\nDESKTOP_HTTP=%s\nDESKTOP_BYTES=%s\nSTATUS_HTTP=%s\nSTATUS_JSON=%s\nSECOND_STATUS_HTTP=%s\nSERVICE_PIDS=%s\nQUIT_HTTP=%s\nLAUNCHER_EXIT=%s\nSERVICE_LOG_TAIL=%s\n' \
  "$EXPECTED_SHA256" "$EXPECTED_BYTES" "$(printf '%s' "$STAPLER_OUTPUT" | /usr/bin/tr '\n' ' ')" "$(printf '%s' "$PKG_SIG_OUTPUT" | /usr/bin/tr '\n' ' ')" \
  "$(printf '%s' "$SPCTL_PKG_OUTPUT" | /usr/bin/tr '\n' ' ')" "$SPCTL_APP_RC" "$(printf '%s' "$SPCTL_APP_OUTPUT" | /usr/bin/tr '\n' ' ')" \
  "$PAYLOAD_TREE_SHA256" "$INSTALLED_TREE_SHA256" "$INSTALLED_FILE_COUNT" "$PAYLOAD_MACHO_COUNT" "$INSTALLED_MACHO_VERIFIED" \
  "$SESSION_URL" "$DESKTOP_CODE" "$DESKTOP_BYTES" "$STATUS_CODE" "$STATUS_JSON" "$SECOND_CODE" "$SERVICE_PIDS" "$QUIT_CODE" "$LAUNCHER_RC" \
  "$(printf '%s' "$SERVICE_LOG_TAIL" | /usr/bin/tr '\n' ' ')"
