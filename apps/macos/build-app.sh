#!/bin/bash
# Build the native BEAST Mac app. Linux cannot compile it.
set -euo pipefail

if [[ "$(uname)" != "Darwin" ]]; then
  echo "build-app.sh: refusing to run because uname is $(uname), not Darwin." >&2
  echo "This is a native macOS app. Linux cannot compile it." >&2
  echo "On a Mac, run ./build-app.sh from apps/macos." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if grep -R -n -E 'import WebKit|WKWebView|UIWebView' "$ROOT/BEAST" --include='*.swift'; then
  echo "Refusing to build: this app does not use WebKit." >&2
  exit 1
fi

if find "$ROOT" \( -name '*.html' -o -name '*.htm' \) ! -path '*/.build/*' ! -path '*/BEAST.app/*' | grep -q .; then
  echo "Refusing to build: this app does not ship an HTML file." >&2
  exit 1
fi

if grep -q "com.apple.security.app-sandbox" "$ROOT/BEAST.entitlements"; then
  echo "BEAST.entitlements must not enable the App Sandbox. The app spawns local CLIs." >&2
  exit 1
fi

if grep -q "com.apple.security.network.client" "$ROOT/BEAST.entitlements"; then
  echo "BEAST.entitlements must not request the network client entitlement." >&2
  exit 1
fi

SDK="$(xcrun --show-sdk-path)"
SWIFTC="$(xcrun --find swiftc)"
SOURCES=(
  "$ROOT/BEAST/BEASTApp.swift"
  "$ROOT/BEAST/ContentView.swift"
  "$ROOT/BEAST/MissionModel.swift"
)

WORK="$ROOT/.build"
rm -rf "$WORK"
mkdir -p "$WORK"

compile_target() {
  local target="$1"
  local output="$2"
  "$SWIFTC" -parse-as-library \
    -swift-version 5 \
    -module-name BEAST \
    -sdk "$SDK" \
    -target "$target" \
    -O \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -o "$output" \
    "${SOURCES[@]}"
}

# macOS 14. Prefer the requested triple, then the same target with an explicit .0
# because some swiftc builds want arm64-apple-macosx14.0.
compile() {
  local target="$1"
  local output="$2"
  if compile_target "$target" "$output"; then
    return 0
  fi
  echo "swiftc rejected -target ${target}; retrying ${target}.0" >&2
  compile_target "${target}.0" "$output"
}

# arm64-apple-macosx14, and x86_64-apple-macosx14 when lipo is available.
compile arm64-apple-macosx14 "$WORK/BEAST-arm64"

LIPO="$(command -v lipo || true)"
if [[ -z "$LIPO" ]]; then
  LIPO="$(xcrun --find lipo 2>/dev/null || true)"
fi

if [[ -n "$LIPO" ]]; then
  compile x86_64-apple-macosx14 "$WORK/BEAST-x86_64"
  "$LIPO" -create "$WORK/BEAST-arm64" "$WORK/BEAST-x86_64" -output "$WORK/BEAST"
  echo "Linked a universal binary with lipo (arm64-apple-macosx14 and x86_64-apple-macosx14)."
else
  cp "$WORK/BEAST-arm64" "$WORK/BEAST"
  echo "lipo is not available. BEAST.app contains the arm64-apple-macosx14 slice only."
fi

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$ROOT/BEAST/Info.plist" >/dev/null
  plutil -lint "$ROOT/BEAST.entitlements" >/dev/null
fi

APP="$ROOT/BEAST.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$WORK/BEAST" "$APP/Contents/MacOS/BEAST"
chmod +x "$APP/Contents/MacOS/BEAST"
cp "$ROOT/BEAST/Info.plist" "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"

if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - --entitlements "$ROOT/BEAST.entitlements" "$APP"
  echo "Ad-hoc signed BEAST.app. Entitlements do not enable the App Sandbox."
fi

echo "Built $APP"
echo "Launch it on a Mac with the beast binary on PATH or BEAST_BIN set."
