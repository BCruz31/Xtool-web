#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/Payload/XToolTest.app
app=build/Payload/XToolTest.app
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=16.0 -fobjc-arc -framework UIKit -framework Foundation Test.m -o "$app/XToolTest"
cp Info.plist "$app/Info.plist"
plutil -lint "$app/Info.plist"
(cd build && zip -qr XToolTest-unsigned.ipa Payload)
