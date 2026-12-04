#!/bin/bash
# Sign, notarize and staple the CuePorch macOS installer built from one exact tagged source tree.
# The unsigned package comes from the product's own packaging/build.py; this script only
# replaces the ad-hoc signature with the Developer ID identities and rebuilds the package.
set -e -o pipefail
export LC_ALL=C

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

# The exact source identity this repository is allowed to sign. Update deliberately, per release.
EXPECTED_COMMIT="76dd1576ccb2a4eb427b766720e5c6d120c7ef13"
EXPECTED_TREE="4f9a4e2da3b47762c96be1c1e7a3ada70f1f8384"
PKG_IDENTIFIER="org.forkcommons.cueporch"
EXPECTED_ARCH="arm64"

: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${SOURCE_TAG:?SOURCE_TAG is required}"
: "${MACOS_CERT_APP_P12_BASE64:?MACOS_CERT_APP_P12_BASE64 is required}"
: "${MACOS_CERT_INSTALLER_P12_BASE64:?MACOS_CERT_INSTALLER_P12_BASE64 is required}"
: "${MACOS_CERT_P12_PASSWORD:?MACOS_CERT_P12_PASSWORD is required}"
: "${APPLE_TEAM_ID:?APPLE_TEAM_ID is required}"
: "${APPLE_API_KEY_P8_BASE64:?APPLE_API_KEY_P8_BASE64 is required}"
: "${APPLE_API_KEY_ID:?APPLE_API_KEY_ID is required}"
: "${APPLE_API_ISSUER_ID:?APPLE_API_ISSUER_ID is required}"

[[ "$SOURCE_TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)-macos-rc\.[0-9]+$ ]] || fail "unexpected SOURCE_TAG format: $SOURCE_TAG"
VERSION="${BASH_REMATCH[1]}"
EXPECTED_REF="refs/tags/$SOURCE_TAG"

SOURCE_DIR="${SOURCE_DIR:-source}"
SIGNED_DIR="${SIGNED_DIR:-$RUNNER_TEMP/signed}"
PKG_BASENAME="CuePorch-$VERSION-macOS-$EXPECTED_ARCH.pkg"
UNSIGNED_PKG="${UNSIGNED_PKG:-$SOURCE_DIR/dist/$PKG_BASENAME}"
SIGNED_PKG="$SIGNED_DIR/$PKG_BASENAME"

APP_IDENTITY="Developer ID Application: SCOTT GREGORY CONVERSE (${APPLE_TEAM_ID})"
INSTALLER_IDENTITY="Developer ID Installer: SCOTT GREGORY CONVERSE (${APPLE_TEAM_ID})"

case "$SIGNED_DIR" in
  "$RUNNER_TEMP"/*) ;;
  *) fail "SIGNED_DIR must be under RUNNER_TEMP" ;;
esac

[ "$(/usr/bin/uname -m)" = "$EXPECTED_ARCH" ] || fail "expected an Apple Silicon ($EXPECTED_ARCH) runner"
[ -f "$UNSIGNED_PKG" ] || fail "unsigned package not found: $UNSIGNED_PKG"
[ -d "$SOURCE_DIR/.git" ] || fail "source checkout missing"

SOURCE_HEAD="$(git -C "$SOURCE_DIR" rev-parse HEAD)"
[ "$SOURCE_HEAD" = "$EXPECTED_COMMIT" ] || fail "source HEAD mismatch"
[ "$(git -C "$SOURCE_DIR" rev-parse 'HEAD^{tree}')" = "$EXPECTED_TREE" ] || fail "source tree mismatch"
[ "$(git -C "$SOURCE_DIR" rev-parse "$EXPECTED_REF^{commit}")" = "$EXPECTED_COMMIT" ] || fail "source tag mismatch"

verify_package_receipt() {
  local receipt="$1"
  local pkg="$2"
  local bytes sha
  [ -f "$receipt" ] || fail "missing package receipt: $receipt"
  [ "$(jq -er '.commit' "$receipt")" = "$EXPECTED_COMMIT" ] || fail "package receipt commit mismatch"
  [ "$(jq -er '.git_tree' "$receipt")" = "$EXPECTED_TREE" ] || fail "package receipt tree mismatch"
  [ "$(jq -er '.version' "$receipt")" = "$VERSION" ] || fail "package receipt version mismatch"
  [ "$(jq -er '.source_dirty' "$receipt")" = "false" ] || fail "package receipt reports a dirty source tree"
  [ "$(jq -er '.platform' "$receipt")" = "Darwin" ] || fail "package receipt platform mismatch"
  [ "$(jq -er '.machine' "$receipt")" = "$EXPECTED_ARCH" ] || fail "package receipt machine mismatch"
  [ "$(jq -er '.artifact' "$receipt")" = "$PKG_BASENAME" ] || fail "package receipt artifact name mismatch"
  bytes="$(/usr/bin/stat -f %z "$pkg")"
  sha="$(/usr/bin/shasum -a 256 "$pkg" | /usr/bin/awk '{print $1}')"
  [ "$(jq -er '.bytes' "$receipt")" = "$bytes" ] || fail "package receipt byte count mismatch"
  [ "$(jq -er '.sha256' "$receipt")" = "$sha" ] || fail "package receipt SHA-256 mismatch"
}

verify_package_receipt "$SOURCE_DIR/dist/package-receipt.json" "$UNSIGNED_PKG"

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

# Leaf code first, then nested bundles deepest-first, then the app: inside-out signing.
payload_files() {
  find "$1" -type f -print0
}

verify_package_info() {
  local f="$1"
  [ -f "$f" ] || fail "missing PackageInfo: $f"
  grep -Fq '<pkg-info' "$f" || fail "PackageInfo missing pkg-info"
  grep -Fq "identifier=\"$PKG_IDENTIFIER\"" "$f" || fail "PackageInfo identifier mismatch"
  grep -Fq "version=\"$VERSION\"" "$f" || fail "PackageInfo version mismatch"
  grep -Fq 'install-location="/"' "$f" || fail "PackageInfo install-location is not /"
}

verify_signature() {
  local path="$1"
  local info
  /usr/bin/codesign --verify --strict --verbose=2 "$path" >/dev/null 2>&1 || fail "codesign verify failed: $path"
  info="$(/usr/bin/codesign -dv --verbose=4 "$path" 2>&1)"
  printf '%s' "$info" | grep -F -- "Authority=$APP_IDENTITY" >/dev/null || fail "wrong signing authority: $path"
  printf '%s' "$info" | grep -F -- "TeamIdentifier=$APPLE_TEAM_ID" >/dev/null || fail "missing team identifier: $path"
  printf '%s' "$info" | grep -F -- "Timestamp=" >/dev/null || fail "missing timestamp: $path"
  printf '%s' "$info" | grep -F -- "flags=0x10000(runtime)" >/dev/null || fail "hardened runtime missing: $path"
}

TOTAL_MACHO_SIGNED=0
TOTAL_MACHO_VERIFIED=0

sign_macho_files() {
  local root="$1"
  local file_path
  while IFS= read -r -d '' file_path; do
    if is_macho_runtime "$file_path"; then
      /usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$file_path"
      verify_signature "$file_path"
      TOTAL_MACHO_SIGNED=$((TOTAL_MACHO_SIGNED + 1))
    fi
  done < <(payload_files "$root")
}

verify_macho_files() {
  local root="$1"
  local file_path
  while IFS= read -r -d '' file_path; do
    if is_macho_runtime "$file_path"; then
      verify_signature "$file_path"
      TOTAL_MACHO_VERIFIED=$((TOTAL_MACHO_VERIFIED + 1))
    fi
  done < <(payload_files "$root")
}

sign_bundles() {
  local root="$1"
  local bundle_path
  while IFS= read -r -d '' bundle_path; do
    /usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$bundle_path"
    verify_signature "$bundle_path"
  done < <(find "$root" -depth -type d \( -name '*.framework' -o -name '*.bundle' -o -name '*.xpc' \) -print0)
}

umask 077
WORK_DIR="$(mktemp -d "$RUNNER_TEMP/cueporch-sign.XXXXXX")"
ORIGINAL_SEARCH_LIST=()
SEARCH_LIST_CHANGED=0
KEYCHAIN=""

cleanup() {
  set +e
  if [ "$SEARCH_LIST_CHANGED" -eq 1 ] && [ "${#ORIGINAL_SEARCH_LIST[@]}" -gt 0 ]; then
    security list-keychains -d user -s "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null 2>&1
  fi
  if [ -n "$KEYCHAIN" ] && [ -e "$KEYCHAIN" ]; then
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

save_user_search_list() {
  local line
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      '"'*'"')
        line="${line#'"'}"; line="${line%'"'}"
        ;;
    esac
    if [ -n "$line" ]; then
      ORIGINAL_SEARCH_LIST+=("$line")
    fi
  done < <(security list-keychains -d user)
}

APP_P12="$WORK_DIR/app.p12"
INSTALLER_P12="$WORK_DIR/installer.p12"
API_KEY_P8="$WORK_DIR/AuthKey.p8"

printf '%s' "$MACOS_CERT_APP_P12_BASE64" | base64 -D > "$APP_P12"
printf '%s' "$MACOS_CERT_INSTALLER_P12_BASE64" | base64 -D > "$INSTALLER_P12"
printf '%s' "$APPLE_API_KEY_P8_BASE64" | base64 -D > "$API_KEY_P8"
chmod 600 "$APP_P12" "$INSTALLER_P12" "$API_KEY_P8"

KEYCHAIN_PASSWORD="$(openssl rand -hex 32)"
KEYCHAIN="$WORK_DIR/cueporch-signing-$(openssl rand -hex 8).keychain-db"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security set-keychain-settings -lut 21600 "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import "$APP_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/codesign
security import "$INSTALLER_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/productsign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
save_user_search_list
security list-keychains -d user -s "$KEYCHAIN" "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null
SEARCH_LIST_CHANGED=1

security find-identity -v -p codesigning "$KEYCHAIN" | grep -F -- "$APP_IDENTITY" >/dev/null || fail "missing Developer ID Application identity"
security find-identity -v "$KEYCHAIN" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "missing Developer ID Installer identity"

umask 022
EXPANDED="$WORK_DIR/expanded"
/usr/sbin/pkgutil --expand-full "$UNSIGNED_PKG" "$EXPANDED"
PAYLOAD_ROOT="$EXPANDED/Payload"
[ -d "$PAYLOAD_ROOT" ] || fail "expanded Payload root missing"
[ -f "$EXPANDED/PackageInfo" ] || fail "expanded PackageInfo missing"
[ ! -e "$EXPANDED/Distribution" ] || fail "unexpected Distribution in component package"
verify_package_info "$EXPANDED/PackageInfo"

APP_DIR="$PAYLOAD_ROOT/Applications/CuePorch.app"
[ -d "$APP_DIR" ] || fail "app bundle missing from payload"
[ -x "$APP_DIR/Contents/MacOS/CuePorch" ] || fail "CuePorch launcher missing or not executable"
[ -x "$APP_DIR/Contents/Resources/service/cueporch-service" ] || fail "cueporch-service missing or not executable"
[ -f "$APP_DIR/Contents/Info.plist" ] || fail "Info.plist missing"
[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$APP_DIR/Contents/Info.plist")" = "$PKG_IDENTIFIER" ] || fail "bundle identifier mismatch"
[ "$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$APP_DIR/Contents/Info.plist")" = "$VERSION" ] || fail "bundle version mismatch"
BUNDLE_COUNT="$(find "$PAYLOAD_ROOT" -type d -name '*.app' -print | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
[ "$BUNDLE_COUNT" = "1" ] || fail "expected exactly one app bundle in the payload, found $BUNDLE_COUNT"
find "$APP_DIR" -type f -path '*/media-tools/ffmpeg' -print -quit | grep -q . || fail "bundled ffmpeg missing"

ORIG_SCRIPTS="$EXPANDED/Scripts"
PRESERVED_SCRIPTS=""
if [ -d "$ORIG_SCRIPTS" ] && [ -n "$(find "$ORIG_SCRIPTS" -mindepth 1 -print -quit)" ]; then
  PRESERVED_SCRIPTS="$WORK_DIR/scripts"
  cp -Rp "$ORIG_SCRIPTS" "$PRESERVED_SCRIPTS"
fi

sign_macho_files "$PAYLOAD_ROOT"
sign_bundles "$PAYLOAD_ROOT"
/usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$APP_DIR"
verify_signature "$APP_DIR"
[ "$TOTAL_MACHO_SIGNED" -gt 0 ] || fail "no Mach-O files found to sign"

UNSIGNED_REPACKED="$WORK_DIR/CuePorch-$VERSION-macOS-$EXPECTED_ARCH-repacked.pkg"
pkgbuild_args=(--root "$PAYLOAD_ROOT" --ownership recommended --identifier "$PKG_IDENTIFIER" --version "$VERSION" --install-location "/")
if [ -n "$PRESERVED_SCRIPTS" ]; then
  pkgbuild_args+=(--scripts "$PRESERVED_SCRIPTS")
fi
/usr/bin/pkgbuild "${pkgbuild_args[@]}" "$UNSIGNED_REPACKED"

rm -rf "$SIGNED_DIR"
mkdir -p "$SIGNED_DIR"
if ! /usr/bin/productsign --sign "$INSTALLER_IDENTITY" --keychain "$KEYCHAIN" "$UNSIGNED_REPACKED" "$SIGNED_PKG" > "$WORK_DIR/productsign.log" 2>&1; then
  cat "$WORK_DIR/productsign.log" >&2
  fail "productsign failed"
fi
[ -f "$SIGNED_PKG" ] || fail "signed package was not created"

SIGNED_EXPANDED="$WORK_DIR/signed-expanded"
/usr/sbin/pkgutil --expand-full "$SIGNED_PKG" "$SIGNED_EXPANDED"
verify_package_info "$SIGNED_EXPANDED/PackageInfo"
SIGNED_APP="$SIGNED_EXPANDED/Payload/Applications/CuePorch.app"
[ -d "$SIGNED_APP" ] || fail "signed app bundle missing from payload"
[ -x "$SIGNED_APP/Contents/MacOS/CuePorch" ] || fail "signed CuePorch launcher missing"
[ -x "$SIGNED_APP/Contents/Resources/service/cueporch-service" ] || fail "signed cueporch-service missing"
if [ -n "$PRESERVED_SCRIPTS" ]; then
  [ -d "$SIGNED_EXPANDED/Scripts" ] || fail "package scripts missing from the signed package"
  diff -r "$PRESERVED_SCRIPTS" "$SIGNED_EXPANDED/Scripts" >/dev/null || fail "package scripts changed in the signed package"
fi
verify_macho_files "$SIGNED_EXPANDED/Payload"
verify_signature "$SIGNED_APP"
[ "$TOTAL_MACHO_VERIFIED" -eq "$TOTAL_MACHO_SIGNED" ] || fail "signed package holds $TOTAL_MACHO_VERIFIED Mach-O files, signed $TOTAL_MACHO_SIGNED"

creds=(--key "$API_KEY_P8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID")
submit_json=$(/usr/bin/xcrun notarytool submit "$SIGNED_PKG" "${creds[@]}" --output-format json) || fail "notarytool submit failed"
submission_id=$(printf '%s' "$submit_json" | jq -er '.id | select(test("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))') || fail "invalid submission id"
printf 'Submission ID: %s\n' "$submission_id"
wait_rc=0
wait_json=$(/usr/bin/xcrun notarytool wait "$submission_id" "${creds[@]}" --timeout 120m --output-format json) || wait_rc=$?
status=$(printf '%s' "${wait_json:-}" | jq -r '.status // empty' 2>/dev/null || true)
if [ "$wait_rc" -ne 0 ] || [ -z "$status" ]; then
  info_json=$(/usr/bin/xcrun notarytool info "$submission_id" "${creds[@]}" --output-format json) || fail "notarytool info failed for submission $submission_id"
  status=$(printf '%s' "$info_json" | jq -er '.status') || fail "missing status for submission $submission_id"
fi
if [ "$status" = "Accepted" ]; then
  printf 'Notarization status: Accepted\n'
else
  /usr/bin/xcrun notarytool log "$submission_id" "${creds[@]}" || true
  fail "Notarization $status for submission $submission_id"
fi

/usr/bin/xcrun stapler staple "$SIGNED_PKG"
/usr/bin/xcrun stapler validate "$SIGNED_PKG"

set +e
PKG_SIG_OUTPUT="$(/usr/sbin/pkgutil --check-signature "$SIGNED_PKG" 2>&1)"
PKG_SIG_RC=$?
SPCTL_OUTPUT="$(/usr/sbin/spctl -a -vvv -t install "$SIGNED_PKG" 2>&1)"
SPCTL_RC=$?
set -e
[ "$PKG_SIG_RC" -eq 0 ] || fail "pkgutil --check-signature failed"
printf '%s' "$PKG_SIG_OUTPUT" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "package signature missing the expected Installer identity"
[ "$SPCTL_RC" -eq 0 ] || fail "spctl install assessment failed"
printf '%s' "$SPCTL_OUTPUT" | grep -F -- "source=Notarized Developer ID" >/dev/null || fail "spctl source is not Notarized Developer ID"

FINAL_EXPANDED="$WORK_DIR/final-expanded"
/usr/sbin/pkgutil --expand-full "$SIGNED_PKG" "$FINAL_EXPANDED"
TOTAL_MACHO_VERIFIED=0
verify_macho_files "$FINAL_EXPANDED/Payload"
verify_signature "$FINAL_EXPANDED/Payload/Applications/CuePorch.app"
[ "$TOTAL_MACHO_VERIFIED" -eq "$TOTAL_MACHO_SIGNED" ] || fail "stapled package holds $TOTAL_MACHO_VERIFIED Mach-O files, signed $TOTAL_MACHO_SIGNED"

printf 'PKG_SIG_OUTPUT=%s\nSPCTL_OUTPUT=%s\nSUBMISSION_ID=%s\nNOTARIZATION_STATUS=%s\nSIGNED_MACHO_COUNT=%s\nVERIFIED_MACHO_COUNT=%s\n' \
  "$PKG_SIG_OUTPUT" "$SPCTL_OUTPUT" "$submission_id" "$status" "$TOTAL_MACHO_SIGNED" "$TOTAL_MACHO_VERIFIED"

( cd "$SIGNED_DIR" && /usr/bin/shasum -a 256 "$PKG_BASENAME" ) | tee "$SIGNED_DIR/SHA256SUMS.txt"
