#!/bin/sh
# Installs berid for this user, without root. `./install.sh --remove` takes it away again;
# your identity and messages stay.
set -e
cd "$(dirname "$0")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
bin="$HOME/.local/bin/berid-desktop"
entry="$data/applications/berid.desktop"
icon="$data/icons/hicolor/512x512/apps/berid.png"
if [ "$1" = "--remove" ]; then
  rm -f "$bin" "$entry" "$icon"
  echo "berid is removed. Your data is still in $data/berid."
  exit 0
fi
mkdir -p "$(dirname "$bin")" "$(dirname "$entry")" "$(dirname "$icon")"
install -m 755 berid-desktop "$bin"
install -m 644 berid.png "$icon"
sed "s|^Exec=.*|Exec=\"$bin\"|" berid.desktop > "$entry"
echo "berid is installed. You find it in the menu, or as $bin"
if ! ldconfig -p 2>/dev/null | grep -q libwebkit2gtk-4.1; then
  echo
  echo "It needs WebKitGTK 4.1:"
  echo "  Arch, CachyOS   sudo pacman -S webkit2gtk-4.1"
  echo "  Fedora          sudo dnf install webkit2gtk4.1"
  echo "  Debian, Ubuntu  sudo apt install libwebkit2gtk-4.1-0"
fi
