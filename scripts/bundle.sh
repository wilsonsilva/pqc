#!/bin/sh
# Builds target/release/pqc.app. Install with: cp -R target/release/pqc.app /Applications/
set -eu
cd "$(dirname "$0")/.."
cargo build --release
app=target/release/pqc.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp Info.plist "$app/Contents/Info.plist"
cp target/release/pqc "$app/Contents/MacOS/pqc"
# App icon: downscale the designer's 1024px PNG into an iconset, then into AppIcon.icns.
iconset=target/release/AppIcon.iconset
rm -rf "$iconset" && mkdir -p "$iconset" "$app/Contents/Resources"
for size in 16 32 128 256 512; do
  sips -z $size $size assets/icon/app-icon-1024.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z $double $double assets/icon/app-icon-1024.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"
# Ad-hoc signature so macOS runs it locally.
codesign --force --sign - "$app"
echo "$app"
