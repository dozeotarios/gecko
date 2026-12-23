#!/bin/bash
set -euo pipefail

CONFIGURATION="${CONFIGURATION:-Debug}"
BUNDLE_ID="${BUNDLE_ID:-}"
APP_NAME="${APP_NAME:-}"
SIGN_MODE="${SIGN_MODE:-ldid}" # ldid (default, CI/sideloaders) or xcode (paid dev team)
TEAM_ID="${TEAM_ID:-}"
ENTITLEMENTS="${ENTITLEMENTS:-Config/Gecko.entitlements}"

rm -rf build/
mkdir -p build

echo "Build Started! (config=$CONFIGURATION sign=$SIGN_MODE)"
echo

XCODE_ARGS=(
  -project Gecko.xcodeproj
  -scheme Gecko
  -configuration "$CONFIGURATION"
  -sdk iphoneos
  -arch arm64e
)

if [ -n "$BUNDLE_ID" ]; then
  XCODE_ARGS+=("PRODUCT_BUNDLE_IDENTIFIER=$BUNDLE_ID")
fi

if [ "$SIGN_MODE" = "xcode" ]; then
  if [ -z "$TEAM_ID" ]; then
    echo "ERROR: TEAM_ID is required when SIGN_MODE=xcode" >&2
    exit 1
  fi
  ENTITLEMENTS="${ENTITLEMENTS_OVERRIDE:-Config/Gecko.sideload.entitlements}"
  XCODE_ARGS+=(
    "DEVELOPMENT_TEAM=$TEAM_ID"
    "CODE_SIGN_STYLE=Automatic"
    "CODE_SIGN_ENTITLEMENTS=$ENTITLEMENTS"
  )
else
  XCODE_ARGS+=(
    "CODE_SIGNING_ALLOWED=NO"
    "CODE_SIGNING_REQUIRED=NO"
    "CODE_SIGN_IDENTITY="
    "CODE_SIGN_ENTITLEMENTS=$ENTITLEMENTS"
  )
fi

xcodebuild "${XCODE_ARGS[@]}" archive -archivePath "$PWD/build/Gecko.xcarchive" 2>&1 | tee "$PWD/build/xcodebuild.log"

APP_PATH="$PWD/build/Gecko.xcarchive/Products/Applications/Gecko.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$PWD/build/Payload"
mkdir -p "$PWD/build/Payload"
cp -R "$APP_PATH" "$PWD/build/Payload/"

INFO_PLIST="$PWD/build/Payload/Gecko.app/Info.plist"
plutil -replace UIFileSharingEnabled -bool YES "$INFO_PLIST"
if [ -n "$APP_NAME" ]; then
  plutil -replace CFBundleDisplayName -string "$APP_NAME" "$INFO_PLIST"
  plutil -replace CFBundleName -string "$APP_NAME" "$INFO_PLIST"
fi
if [ -n "$BUNDLE_ID" ]; then
  plutil -replace CFBundleIdentifier -string "$BUNDLE_ID" "$INFO_PLIST"
fi

if [ "$SIGN_MODE" = "ldid" ]; then
  if ! command -v ldid >/dev/null 2>&1; then
    echo "ERROR: ldid not installed. Install with: brew install ldid" >&2
    exit 1
  fi
  ldid -S"$ENTITLEMENTS" "$PWD/build/Payload/Gecko.app/Gecko"
fi

(cd "$PWD/build" && /usr/bin/zip -qry Gecko.ipa Payload)

echo
echo "Build Successful!"
echo "IPA at: build/Gecko.ipa"
exit 0
