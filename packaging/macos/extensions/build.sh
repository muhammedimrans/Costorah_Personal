#!/bin/bash
# Build Costorah Guard.app (the macOS network filter and Endpoint Security system extensions).
#
#   build.sh --check    compile everything for this Mac, run the policy tests, lint the plists (no signing; CI runs this)
#   build.sh            build a universal, signed app in packaging/macos/extensions/build/ (needs Apple's approval
#                       first, see README.md); set these:
#       TEAM_ID         your Apple Developer team ID
#       SIGN_IDENTITY   "Developer ID Application: NAME (TEAM_ID)"
#       HOST_PROFILE    Developer ID provisioning profile for com.costorah.guard
#       FILTER_PROFILE  ... for com.costorah.guard.filter (Network Extension: content filter)
#       ES_PROFILE      ... for com.costorah.guard.es (Endpoint Security)
#       NOTARY_PROFILE  optional: a `xcrun notarytool store-credentials` profile; the app is then notarized and stapled
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
MIN=12.0
SHARED=("$HERE/Shared/Policy.swift" "$HERE/Shared/Process.swift")

[ "$(uname -s)" = Darwin ] || { echo "build.sh: macOS only" >&2; exit 1; }

# compile ARCH OUT MODULE SOURCES... -- LINK FLAGS...
compile() {
    local arch="$1" out="$2" module="$3"
    shift 3
    local srcs=()
    while [ "$1" != "--" ]; do srcs+=("$1"); shift; done
    shift
    xcrun swiftc -O -target "$arch-apple-macos$MIN" -module-name "$module" -o "$out" "${srcs[@]}" "$@"
}

build_all() { # ARCH OUTDIR
    local arch="$1" out="$2"
    mkdir -p "$out"
    compile "$arch" "$out/filter" NetworkFilter "${SHARED[@]}" "$HERE/NetworkFilter/FilterDataProvider.swift" "$HERE/NetworkFilter/main.swift" -- -framework NetworkExtension
    compile "$arch" "$out/es" EndpointSecurityClient "${SHARED[@]}" "$HERE/EndpointSecurity/main.swift" -- -lEndpointSecurity
    compile "$arch" "$out/host" CostorahGuard "$HERE/Shared/Policy.swift" "$HERE/HostApp/main.swift" -- -framework SystemExtensions -framework NetworkExtension
}

if [ "${1:-}" = "--check" ]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    arch="$(uname -m)"
    echo "== policy tests"
    xcrun swiftc -target "$arch-apple-macos$MIN" -module-name PolicyTests -o "$tmp/policy-tests" "$HERE/Shared/Policy.swift" "$HERE/Shared/Tests/main.swift"
    "$tmp/policy-tests"
    echo "== compile the extensions and the app ($arch)"
    build_all "$arch" "$tmp/bin"
    echo "== plists"
    for f in "$HERE"/*/Info.plist "$HERE"/*/*.entitlements; do plutil -lint "$f"; done
    echo "macOS extensions check passed (built, not signed: they need Apple's entitlements to run)"
    exit 0
fi

: "${TEAM_ID:?set TEAM_ID}" "${SIGN_IDENTITY:?set SIGN_IDENTITY}"
: "${HOST_PROFILE:?set HOST_PROFILE}" "${FILTER_PROFILE:?set FILTER_PROFILE}" "${ES_PROFILE:?set ES_PROFILE}"

BUILD="$HERE/build"
APP="$BUILD/Costorah Guard.app"
rm -rf "$BUILD"
build_all arm64 "$BUILD/arm64"
build_all x86_64 "$BUILD/x86_64"

fill() { sed -e "s/@TEAM_ID@/$TEAM_ID/g" -e "s/@VERSION@/$VERSION/g" "$1" > "$2"; }

ext_bundle() { # ID BINARY_NAME SRC_DIR ENTITLEMENTS PROFILE
    local id="$1" bin="$2" src="$3" ent="$4" profile="$5"
    local dir="$APP/Contents/Library/SystemExtensions/$id.systemextension"
    mkdir -p "$dir/Contents/MacOS"
    lipo -create "$BUILD/arm64/$bin" "$BUILD/x86_64/$bin" -output "$dir/Contents/MacOS/$id"
    fill "$src/Info.plist" "$dir/Contents/Info.plist"
    cp "$profile" "$dir/Contents/embedded.provisionprofile"
    fill "$src/$ent" "$BUILD/$id.entitlements"
    codesign --force --timestamp --options runtime --entitlements "$BUILD/$id.entitlements" --sign "$SIGN_IDENTITY" "$dir"
}

mkdir -p "$APP/Contents/MacOS"
lipo -create "$BUILD/arm64/host" "$BUILD/x86_64/host" -output "$APP/Contents/MacOS/Costorah Guard"
fill "$HERE/HostApp/Info.plist" "$APP/Contents/Info.plist"
cp "$HOST_PROFILE" "$APP/Contents/embedded.provisionprofile"
ext_bundle com.costorah.guard.filter filter "$HERE/NetworkFilter" NetworkFilter.entitlements "$FILTER_PROFILE"
ext_bundle com.costorah.guard.es es "$HERE/EndpointSecurity" EndpointSecurity.entitlements "$ES_PROFILE"
fill "$HERE/HostApp/HostApp.entitlements" "$BUILD/host.entitlements"
codesign --force --timestamp --options runtime --entitlements "$BUILD/host.entitlements" --sign "$SIGN_IDENTITY" "$APP"
codesign --verify --deep --strict "$APP"

if [ -n "${NOTARY_PROFILE:-}" ]; then
    (cd "$BUILD" && ditto -c -k --keepParent "Costorah Guard.app" CostorahGuard.zip)
    xcrun notarytool submit "$BUILD/CostorahGuard.zip" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
fi
echo "built $APP"
