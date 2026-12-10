#!/bin/sh
# Install the beast CLI and the desktop app side by side for one user (no root).
#   scripts/install.sh [--from DIR] [--prefix DIR]
# DIR holds the built `beast` and `beast-gui` (default: target/release).
# PREFIX is where they go (default: ~/.local): bin/ and share/applications/.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
from="$here/target/release"
prefix="${HOME:-/tmp}/.local"
while [ $# -gt 0 ]; do
  case "$1" in
    --from) from=$2; shift 2 ;;
    --prefix) prefix=$2; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

for name in beast beast-gui; do
  if [ ! -x "$from/$name" ]; then
    echo "install.sh: $from/$name not found; run: cargo build --release -p beast-cli -p beast-gui" >&2
    exit 1
  fi
done

mkdir -p "$prefix/bin" "$prefix/share/applications"
install -m 755 "$from/beast" "$prefix/bin/beast"
install -m 755 "$from/beast-gui" "$prefix/bin/beast-gui"
# The menu entry points at the installed app by absolute path.
sed "s|^Exec=.*|Exec=$prefix/bin/beast-gui|" "$here/apps/linux/beast-gui.desktop" \
  > "$prefix/share/applications/beast-gui.desktop"
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$prefix/share/applications/beast-gui.desktop"
fi

echo "installed beast and beast-gui into $prefix/bin"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) echo "add $prefix/bin to PATH to run \`beast\` and \`beast app\` from a terminal" ;;
esac
