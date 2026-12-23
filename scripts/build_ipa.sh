#!/bin/bash
set -euo pipefail

rm -rf build/
mkdir -p build

echo "Build Started!"
echo

xcodebuild \
  -project Gecko.xcodeproj \
  -scheme Gecko \
  -configuration Debug \
  -sdk iphoneos \
  -arch arm64e \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="Config/Gecko.entitlements" \
  archive \
  -archivePath "$PWD/build/Gecko.xcarchive" 2>&1 | tee "$PWD/build/xcodebuild.log"

APP_PATH="$PWD/build/Gecko.xcarchive/Products/Applications/Gecko.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$PWD/build/Payload"
mkdir -p "$PWD/build/Payload"
cp -R "$APP_PATH" "$PWD/build/Payload/"
# patch Info.plist
plutil -replace UIFileSharingEnabled -bool YES "$PWD/build/Payload/Gecko.app/Info.plist"
# sign with ldid + entitlements
if ! command -v ldid >/dev/null 2>&1; then
  echo "ERROR: ldid not installed. Install with: brew install ldid" >&2
  exit 1
fi
ldid -SConfig/Gecko.entitlements "$PWD/build/Payload/Gecko.app/Gecko"
(cd "$PWD/build" && /usr/bin/zip -qry Gecko.ipa Payload)

echo
echo "Build Successful!"
echo "IPA at: build/Gecko.ipa"
exit 0
