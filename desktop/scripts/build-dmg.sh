#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
APP_PATH="$ROOT_DIR/target/release/bundle/macos/LeakShield.app"
DMG_DIR="$ROOT_DIR/target/release/bundle/dmg"
FINAL_DMG="$DMG_DIR/LeakShield_1.0.0_aarch64.dmg"
RW_DMG="/tmp/LeakShield_rw_$$.dmg"
BG_IMG="$ROOT_DIR/desktop/src-tauri/dmg-background.png"
CD_ICON="$ROOT_DIR/icon-source.png"
APPS_ICON="$ROOT_DIR/desktop/src-tauri/apps-folder-icon.png"
VOL_NAME="LeakShield"
MOUNT_POINT="/Volumes/$VOL_NAME"

if [ ! -d "$APP_PATH" ]; then
  echo "Error: $APP_PATH not found. Run tauri build --bundles app first." >&2
  exit 1
fi

mkdir -p "$DMG_DIR"

# Eject any already-mounted LeakShield volume
if [ -d "$MOUNT_POINT" ]; then
  hdiutil detach "$MOUNT_POINT" -force >/dev/null 2>&1 || true
fi

rm -f "$RW_DMG" "$FINAL_DMG"

# Create writable HFS+ DMG
hdiutil create -size 40m -fs HFS+ -volname "$VOL_NAME" "$RW_DMG" >/dev/null
hdiutil attach "$RW_DMG" -mountpoint "$MOUNT_POINT" -nobrowse >/dev/null

# Copy LeakShield.app intact and strip any stale xattrs before setting custom circular CD icon
cp -R "$APP_PATH" "$MOUNT_POINT/LeakShield.app"
rm -f "$MOUNT_POINT/LeakShield.app/Icon"$'\r'
xattr -cr "$MOUNT_POINT/LeakShield.app" || true

# Copy 660x400 @ 72 DPI background image into strictly hidden .background folder
mkdir -p "$MOUNT_POINT/.background"
cp "$BG_IMG" "$MOUNT_POINT/.background/dmg-background.png"
chflags hidden "$MOUNT_POINT/.background"
if command -v SetFile >/dev/null 2>&1; then
  SetFile -a V "$MOUNT_POINT/.background" || true
fi

# Create a native Finder alias to /Applications
osascript <<EOF
tell application "Finder"
  make alias file to POSIX file "/Applications" at POSIX file "$MOUNT_POINT"
end tell
EOF

# Apply pure circular transparent CD icon to LeakShield.app (bypasses macOS Tahoe black squircle plate)
# and bespoke flat cream-and-pine icon to the Applications alias
swift - "$MOUNT_POINT/LeakShield.app" "$CD_ICON" "$MOUNT_POINT/Applications" "$APPS_ICON" <<'SWIFT'
import AppKit
import Foundation

let args = CommandLine.arguments
if let cdImg = NSImage(contentsOfFile: args[2]) {
    NSWorkspace.shared.setIcon(cdImg, forFile: args[1], options: [])
}
if let appsImg = NSImage(contentsOfFile: args[4]) {
    NSWorkspace.shared.setIcon(appsImg, forFile: args[3], options: [])
}
SWIFT

# Configure Finder window layout:
# - bounds {160, 140, 820, 568} => 660px wide x 428px outer (400px content + 28px titlebar)
# - icon size 140px centered cleanly in both slots with labels below the borders
osascript <<EOF
tell application "Finder"
  tell disk "$VOL_NAME"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set the bounds of container window to {160, 140, 820, 568}
    set viewOptions to the icon view options of container window
    set arrangement of viewOptions to not arranged
    set icon size of viewOptions to 140
    set text size of viewOptions to 12
    set background picture of viewOptions to file ".background:dmg-background.png"
    set position of item "LeakShield.app" of container window to {196, 162}
    set position of item "Applications" of container window to {472, 168}
    try
      set position of item ".background" of container window to {1200, 1200}
    end try
    close
    open
    update without registering applications
    delay 2
    close
  end tell
end tell
EOF

sync
hdiutil detach "$MOUNT_POINT" -force >/dev/null
hdiutil convert "$RW_DMG" -format UDZO -imagekey zlib-level=9 -o "$FINAL_DMG" >/dev/null
rm -f "$RW_DMG"

echo "Built DMG: $FINAL_DMG"
ls -lh "$FINAL_DMG"
