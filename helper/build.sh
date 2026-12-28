#!/bin/sh
# Builds "Mac Watch.app" from main.swift with Apple's own compiler.
# Every build is a new app to macOS: Full Disk Access has to be switched off and on again afterwards.
set -e; cd "$(dirname "$0")"; A="../Mac Watch.app"
mkdir -p "$A/Contents/MacOS" "$A/Contents/Resources"; cp AppIcon.icns "$A/Contents/Resources/"
cat > "$A/Contents/Info.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.mac-watch.helper</string><key>CFBundleName</key><string>Mac Watch</string>
<key>CFBundleExecutable</key><string>MacWatch</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>LSUIElement</key><true/><key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSLocationUsageDescription</key><string>Keeps the home dot on your Mac watch globe at your current city. Apple turns your position into the city name. Only the city is kept, on this Mac.</string>
<key>NSLocationWhenInUseUsageDescription</key><string>Keeps the home dot on your Mac watch globe at your current city. Apple turns your position into the city name. Only the city is kept, on this Mac.</string>
</dict></plist>
P
xcrun swiftc -O main.swift -o "$A/Contents/MacOS/MacWatch"
# The protected runtime stops other programs from loading their code into this app and using its permissions.
E=$(mktemp); cat > "$E" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.personal-information.location</key><true/></dict></plist>
P
codesign --force --options runtime --entitlements "$E" --sign - "$A"; rm -f "$E"; echo "built"
