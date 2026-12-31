#!/usr/bin/env bash
# Wraps the finished program without changing a byte of it, so that the proof of the
# program also holds for the installed copy.
# Usage: linux.sh <program> <version> <amd64|arm64> <output folder>
set -euo pipefail
program=$(realpath "$1") version=${2#v} arch=$3 out=$(realpath "$4")
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
name="berid-desktop-v$version-linux-$arch"

d="$tmp/$name"
mkdir "$d"
install -m 755 "$program" "$d/berid-desktop"
install -m 755 install.sh "$d/install.sh"
install -m 644 berid.desktop ../../LICENSE "$d/"
install -m 644 ../icons/icon.png "$d/berid.png"
tar -C "$tmp" --owner=0 --group=0 --sort=name -czf "$out/$name.tar.gz" "$name"

r="$tmp/deb"
install -Dm 755 "$program" "$r/usr/bin/berid-desktop"
install -Dm 644 berid.desktop "$r/usr/share/applications/berid.desktop"
install -Dm 644 ../icons/icon.png "$r/usr/share/icons/hicolor/512x512/apps/berid.png"
install -Dm 644 ../../LICENSE "$r/usr/share/doc/berid-desktop/copyright"
mkdir "$r/DEBIAN"
cat > "$r/DEBIAN/control" <<C
Package: berid-desktop
Version: $version
Architecture: $arch
Maintainer: Bayram Kotan <noreply@berid.link>
Depends: libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0
Section: net
Priority: optional
Homepage: https://berid.link
Description: End-to-end encrypted messenger
 No phone number, no e-mail, no account: your address is the fingerprint of your
 key. berid shows live who can read a chat, where the connection goes, and that
 the program is the one built from its public source.
C
dpkg-deb --root-owner-group --build "$r" "$out/$name.deb" >/dev/null
echo "$name.tar.gz, $name.deb"
