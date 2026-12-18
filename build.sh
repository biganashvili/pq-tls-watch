#!/usr/bin/env bash
#
# build.sh - build "PQ TLS Watch.app" with OpenSSL bundled inside, and a .dmg to install it.
#
# Needs: Xcode Command Line Tools (swift) and Homebrew openssl@3 (3.5+) at build time only.
# Output: build/PQ TLS Watch.app and build/PQ-TLS-Watch-<version>.dmg
#
# Usage: ./build.sh                 (VERSION=1.2.3 ./build.sh to set the version)

set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="PQ TLS Watch"
VERSION="${VERSION:-1.0.0}"
BUILD="$PWD/build"
APP="$BUILD/$APP_NAME.app"
RES="$APP/Contents/Resources"
SSL_DIR="$RES/openssl"
OPENSSL_PREFIX=$(cd "${OPENSSL_PREFIX:-/opt/homebrew/opt/openssl@3}" && pwd -P)

"$OPENSSL_PREFIX/bin/openssl" list -kem-algorithms | grep -qi ML-KEM \
  || { echo "error: $OPENSSL_PREFIX has no ML-KEM support (need OpenSSL 3.5+)" >&2; exit 1; }

echo "==> Compiling"
swift build -c release --arch arm64
BIN=$(swift build -c release --arch arm64 --show-bin-path)/PQTLSWatch

echo "==> Assembling $APP_NAME.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$SSL_DIR/bin" "$SSL_DIR/lib"
cp "$BIN" "$APP/Contents/MacOS/PQTLSWatch"
cp Resources/tls-pq-check.sh "$RES/tls-pq-check.sh"
cp Resources/default-domains.txt "$RES/default-domains.txt"
chmod 755 "$RES/tls-pq-check.sh"

echo "==> Bundling OpenSSL from $OPENSSL_PREFIX"
cp "$OPENSSL_PREFIX/bin/openssl" "$SSL_DIR/bin/openssl"
cp "$OPENSSL_PREFIX/lib/libssl.3.dylib" "$OPENSSL_PREFIX/lib/libcrypto.3.dylib" "$SSL_DIR/lib/"
cp "$OPENSSL_PREFIX/LICENSE.txt" "$SSL_DIR/LICENSE.txt"
CERTS="${HOMEBREW_PREFIX:-/opt/homebrew}/etc/openssl@3/cert.pem"
[ -r "$CERTS" ] || CERTS=/etc/ssl/cert.pem
cp -L "$CERTS" "$SSL_DIR/cert.pem"
chmod u+w "$SSL_DIR"/bin/* "$SSL_DIR"/lib/*

# Point every OpenSSL load command at the copies inside the bundle.
relink() {  # relink FILE NEW_PREFIX
  local file=$1 prefix=$2 dep
  for dep in $(otool -L "$file" | awk 'NR>1 && /lib(ssl|crypto)\.3\.dylib/ {print $1}'); do
    install_name_tool -change "$dep" "$prefix/$(basename "$dep")" "$file" 2>/dev/null
  done
}
install_name_tool -id "@loader_path/libssl.3.dylib" "$SSL_DIR/lib/libssl.3.dylib" 2>/dev/null
install_name_tool -id "@loader_path/libcrypto.3.dylib" "$SSL_DIR/lib/libcrypto.3.dylib" 2>/dev/null
relink "$SSL_DIR/lib/libssl.3.dylib" "@loader_path"
relink "$SSL_DIR/bin/openssl" "@executable_path/../lib"
if otool -L "$SSL_DIR/bin/openssl" "$SSL_DIR"/lib/*.dylib | grep -q '/opt/homebrew\|/usr/local/opt'; then
  echo "error: bundled OpenSSL still references Homebrew paths" >&2; exit 1
fi
MINOS=$(vtool -show-build "$SSL_DIR/bin/openssl" | awk '/minos/ {print $2; exit}')

sed -e "s/@VERSION@/$VERSION/g" -e "s/@MINOS@/${MINOS:-13.0}/g" Resources/Info.plist >"$APP/Contents/Info.plist"

echo "==> Icon"
ICONSET="$BUILD/AppIcon.iconset"
rm -rf "$ICONSET"; mkdir -p "$ICONSET"
swift scripts/make-icon.swift "$BUILD/AppIcon.png"
for s in 16 32 128 256 512; do
  sips -z $s $s "$BUILD/AppIcon.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) "$BUILD/AppIcon.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RES/AppIcon.icns"

echo "==> Signing (ad-hoc)"
codesign --force --sign - "$SSL_DIR"/lib/*.dylib "$SSL_DIR/bin/openssl"
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"

echo "==> Smoke test of bundled OpenSSL"
env -i "$SSL_DIR/bin/openssl" version
env -i "$SSL_DIR/bin/openssl" list -kem-algorithms | grep -i 'ML-KEM' | head -1

echo "==> Disk image"
DMG="$BUILD/PQ-TLS-Watch-$VERSION.dmg"
STAGE="$BUILD/dmg"
rm -rf "$STAGE" "$DMG"; mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG" >/dev/null
rm -rf "$STAGE" "$ICONSET"
echo "Done: $DMG"
