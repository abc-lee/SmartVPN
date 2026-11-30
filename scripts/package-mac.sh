#!/bin/sh
# Build the macOS app bundle and its DMG: dist/SmartVPN.app and
# dist/SmartVPN-<version>.dmg.
#
# The bundle is signed with a self-signed code-signing identity, created on this
# machine the first time and reused after that: the subject is fixed, so a
# re-run finds the same certificate instead of accumulating one per build. The
# identity lives in its own keychain with a throwaway password, never in the
# login keychain — using a key from there makes macOS ask the user for
# permission, and a build script may not stop to answer a dialog.
#
# The DMG is the product: the signed bundle plus the `Applications` symlink the
# Finder window shows, compressed. No installer, no notarization.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

# The signing identity. `keychain_password` is a lock on a local, throwaway
# keychain; the private key is only as valuable as this self-signed build.
keychain="$HOME/Library/Keychains/sv-signing.keychain-db"
keychain_password=svtmp
identity="SmartVPN Self-Signed"

work=
stage=
original_search_list=
search_list_added=0

cleanup() {
    # The trap is armed before the helpers are defined; an early failure must not
    # turn into "command not found" in the middle of the real error.
    command -v restore_search_list >/dev/null 2>&1 && restore_search_list || true
    [ -n "$work" ] && rm -rf "$work"
    [ -n "$stage" ] && rm -rf "$stage"
    [ -n "$original_search_list" ] && rm -f "$original_search_list"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- the bundle ------------------------------------------------------------

cargo build --release -p sv-cli

release_bin="$root/target/release/smartvpn"
if [ ! -x "$release_bin" ]; then
    echo "package-mac: missing $release_bin" >&2
    exit 1
fi

# The version comes from the binary itself, so the bundle, the DMG and the code
# can never disagree about what release this is.
version=$("$release_bin" --version | awk '{print $NF}')
echo "version: $version"

app="$root/dist/SmartVPN.app"
contents="$app/Contents"
bundle_bin="$contents/MacOS/smartvpn"
dmg="$root/dist/SmartVPN-$version.dmg"

rm -rf "$app"
mkdir -p "$contents/MacOS"
cp "$release_bin" "$bundle_bin"
chmod 0755 "$bundle_bin"

# The engine helper: the same binary, one file, and the only file in the bundle
# that may carry the setuid bit (macOS refuses AppKit inside a setugid process,
# so the privilege cannot sit on the app's own executable).
mkdir -p "$contents/Helpers"
cp "$release_bin" "$contents/Helpers/smartvpn-engine"
chmod 0755 "$contents/Helpers/smartvpn-engine"

# The bundle's icon: the same artwork the Windows build embeds, built into an
# .icns from the iconset checked into the repo. A Finder window with a generic
# application icon reads as "something unpacked", not as an installed product.
iconset="$root/assets/icons/smartvpn.iconset"
if [ -d "$iconset" ]; then
    mkdir -p "$contents/Resources"
    iconutil -c icns "$iconset" -o "$contents/Resources/AppIcon.icns"
else
    echo "package-mac: missing $iconset" >&2
    exit 1
fi

cat > "$contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>com.smartvpn.engine</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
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

# ---- the signing identity --------------------------------------------------

# The user's keychain search list, one unquoted path per line. `codesign` only
# looks for identities in this list, so the signing keychain is added for the
# one call and the list is put back before the script continues.
search_list() {
    security list-keychains -d user |
        sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//'
}

add_keychain_to_search_list() {
    search_list > "$original_search_list"
    set --
    while IFS= read -r path; do
        [ -n "$path" ] && set -- "$@" "$path"
    done < "$original_search_list"
    security list-keychains -d user -s "$keychain" "$@"
    search_list_added=1
}

restore_search_list() {
    [ "$search_list_added" -eq 1 ] || return 0
    set --
    while IFS= read -r path; do
        [ -n "$path" ] && set -- "$@" "$path"
    done < "$original_search_list"
    if [ "$#" -gt 0 ]; then
        security list-keychains -d user -s "$@" || true
    fi
    search_list_added=0
}

# Every command below must be able to run without a dialog: a build script may
# not stop and ask for a password. The one order that guarantees it is unlock
# first, then change settings - `set-keychain-settings` on a locked keychain is
# what makes macOS raise the "security wants to use your keychain" prompt (it did
# once, which is why this comment exists).
if [ -f "$keychain" ]; then
    if ! security unlock-keychain -p "$keychain_password" "$keychain" 2>/dev/null; then
        echo "package-mac: cannot unlock $keychain without a prompt; refusing to continue" >&2
        exit 1
    fi
else
    security create-keychain -p "$keychain_password" "$keychain"
fi
# Unlocked for six hours: long enough for any packaging run, short enough that
# the throwaway keychain does not stay open after the working day.
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"

# An identity the import half-finished (or a keychain recreated empty by an
# interrupted run) would make `codesign` ask for permission instead of failing:
# start from a clean keychain in that case, still without prompting.
if [ -f "$keychain" ] && ! security find-identity -p codesigning "$keychain" 2>/dev/null | grep -q .; then
    security delete-keychain "$keychain" 2>/dev/null || true
    security create-keychain -p "$keychain_password" "$keychain"
    security set-keychain-settings -lut 21600 "$keychain"
    security unlock-keychain -p "$keychain_password" "$keychain"
fi

if ! security find-identity -p codesigning "$keychain" 2>/dev/null | grep -q "\"$identity\""; then
    work=$(mktemp -d)
    cat > "$work/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = SmartVPN Self-Signed
O = SmartVPN
C = US
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
EOF
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
        -config "$work/openssl.cnf" \
        -keyout "$work/identity.key" -out "$work/identity.crt"
    # `-legacy`: the modern PKCS#12 encryption is one Security.framework
    # refuses with "MAC verification failed during PKCS12 import".
    openssl pkcs12 -export -legacy \
        -inkey "$work/identity.key" -in "$work/identity.crt" \
        -out "$work/identity.p12" -name "$identity" -passout "pass:$keychain_password"
    # `-A` grants every application access to the key (a throwaway local key has
    # nothing to protect from this machine's own processes), and the partition
    # list is what lets `codesign` use it without a prompt.
    security import "$work/identity.p12" -k "$keychain" \
        -P "$keychain_password" -T /usr/bin/codesign -A
    security set-key-partition-list \
        -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" >/dev/null
    if ! security find-identity -p codesigning "$keychain" 2>/dev/null | grep -q "\"$identity\""; then
        echo "package-mac: the identity did not import; refusing to sign (codesign would prompt)" >&2
        exit 1
    fi
    rm -rf "$work"
    work=
    echo "identity: created '$identity' in $keychain"
else
    echo "identity: reusing '$identity' from $keychain"
fi

# ---- sign ------------------------------------------------------------------

original_search_list=$(mktemp)
add_keychain_to_search_list
# Nested code first: a bundled helper is a separate code object, and the outer
# signature is only accepted once it is signed itself.
codesign --force --keychain "$keychain" --sign "$identity" "$contents/Helpers/smartvpn-engine"
codesign --force --keychain "$keychain" --sign "$identity" "$app"
restore_search_list

codesign --verify --strict --verbose=2 "$app"
authority=$(codesign -dvv "$app" 2>&1 | sed -n 's/^Authority=//p' | head -1)
if [ "$authority" != "$identity" ]; then
    echo "package-mac: signed by '$authority', not '$identity'" >&2
    exit 1
fi
echo "authority: $authority"

# ---- the disk image --------------------------------------------------------

stage=$(mktemp -d "$root/dist/.dmg-stage.XXXXXX")
# `mktemp -d` makes 0700; the mounted volume root is this directory, and a
# 0700 root owned by the build user is a disk image another user cannot browse.
chmod 0755 "$stage"
# `ditto`, not `cp -R`: it preserves the code signature's extended attributes,
# and a signature copied without them fails `--verify` on the mounted image.
ditto "$app" "$stage/SmartVPN.app"
ln -s /Applications "$stage/Applications"

rm -f "$dmg"
hdiutil create -volname "SmartVPN $version" -srcfolder "$stage" -ov -format UDZO "$dmg"
hdiutil verify "$dmg"
rm -rf "$stage"
stage=

echo "bundle: $app"
echo "dmg   : $dmg"
"$bundle_bin" --version
