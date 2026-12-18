#!/usr/bin/env bash
set -euo pipefail

STAGE_DIR="$(mktemp -d /tmp/awg-update.XXXXXX)"
BACKUP_DIR="$(mktemp -d /tmp/awg-backup.XXXXXX)"
trap 'rm -rf "$STAGE_DIR" "$BACKUP_DIR"' EXIT

echo "[1/5] Backing up existing AmneziaWG binaries..."
for bin in amneziawg-go awg awg-quick; do
    if [ -f "/usr/local/bin/$bin" ]; then
        cp -a "/usr/local/bin/$bin" "$BACKUP_DIR/$bin"
    fi
done

rollback() {
    echo "[ROLLBACK] Update failed! Restoring previous AmneziaWG binaries..."
    for bin in amneziawg-go awg awg-quick; do
        if [ -f "$BACKUP_DIR/$bin" ]; then
            cp -a "$BACKUP_DIR/$bin" "/usr/local/bin/$bin"
        fi
    done
    exit 1
}
trap rollback ERR

echo "[2/5] Cloning latest amnezia-vpn/amneziawg-go..."
git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go.git "$STAGE_DIR/amneziawg-go"
cd "$STAGE_DIR/amneziawg-go"
NEW_GO_VER="$(git rev-parse --short HEAD)"
echo "[3/5] Building amneziawg-go ($NEW_GO_VER)..."
make

echo "[4/5] Cloning & building latest amnezia-vpn/amneziawg-tools..."
git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git "$STAGE_DIR/amneziawg-tools"
cd "$STAGE_DIR/amneziawg-tools/src"
NEW_TOOLS_VER="$(git rev-parse --short HEAD)"
echo "Building amneziawg-tools ($NEW_TOOLS_VER)..."
make

echo "[5/5] Installing updated binaries atomically..."
install -m 0755 "$STAGE_DIR/amneziawg-go/amneziawg-go" /usr/local/bin/amneziawg-go.new
mv -f /usr/local/bin/amneziawg-go.new /usr/local/bin/amneziawg-go

if [ -f "$STAGE_DIR/amneziawg-tools/src/awg" ]; then
    install -m 0755 "$STAGE_DIR/amneziawg-tools/src/awg" /usr/local/bin/awg.new
else
    install -m 0755 "$STAGE_DIR/amneziawg-tools/src/wg" /usr/local/bin/awg.new
fi
mv -f /usr/local/bin/awg.new /usr/local/bin/awg

install -m 0755 "$STAGE_DIR/amneziawg-tools/src/wg-quick/linux.bash" /usr/local/bin/awg-quick.new
mv -f /usr/local/bin/awg-quick.new /usr/local/bin/awg-quick

mkdir -p /etc/amnezia
echo "$NEW_GO_VER" > /etc/amnezia/awg_go_version
echo "$NEW_TOOLS_VER" > /etc/amnezia/awg_tools_version

echo "[DONE] Updated amneziawg-go -> $NEW_GO_VER, amneziawg-tools -> $NEW_TOOLS_VER"
