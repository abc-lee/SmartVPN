#!/bin/sh
# Build the macOS app bundle: dist/SmartVPN.app, which is the release binary
# plus the Info.plist that keeps it out of the Dock (`LSUIElement`). The tray
# itself is a mode of that binary (`serve --tray`); there is no second program
# in here. No DMG, no installer, no signing identity beyond ad-hoc.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

app="$root/dist/SmartVPN.app"
contents="$app/Contents"
release_bin="$root/target/release/smartvpn"
bundle_bin="$contents/MacOS/smartvpn"

cargo build --release -p sv-cli

if [ ! -x "$release_bin" ]; then
    echo "package-mac: missing $release_bin" >&2
    exit 1
fi

# The version comes from the binary itself, so the bundle and the code can never
# disagree about what release this is.
version=$("$release_bin" --version | awk '{print $NF}')
echo "version: $version"

rm -rf "$app"
mkdir -p "$contents/MacOS"
cp "$release_bin" "$bundle_bin"
chmod 0755 "$bundle_bin"

cat > "$contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>com.smartvpn.engine</string>
    <key>CFBundleName</key><string>SmartVPN</string>
    <key>CFBundleDisplayName</key><string>SmartVPN</string>
    <key>CFBundleExecutable</key><string>smartvpn</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

plutil -lint "$contents/Info.plist"

# Ad-hoc only: a local bundle that Gatekeeper will still launch, with nothing
# to verify against and no keychain identity to require.
codesign --force --sign - "$app"
codesign --verify --strict "$app"

echo "bundle: $app"
echo "binary: $bundle_bin"
"$bundle_bin" --version
