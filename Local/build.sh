#!/bin/bash
# Build the personal edition without an Apple developer account.
set -euo pipefail
cd "$(dirname "$0")/.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
base=local.secretive
case "${1:-}" in
    --test|--test-focus|--test-locked) base=local.secretive.test ;;
    --install|"") ;;
    *) echo "Usage: Local/build.sh [--test|--test-focus|--test-locked|--install]" >&2; exit 2 ;;
esac

work="$PWD/build/$base"
mkdir -p "$work/Sources"
rsync -a --delete --exclude=.build --exclude=.swiftpm --exclude=xcuserdata --exclude=OpenSource.xcconfig Sources/ "$work/Sources/"
/usr/bin/python3 Local/project.py "$work/Sources" "$base"

xcodebuild -quiet -project "$work/Sources/Secretive.xcodeproj" -scheme Secretive \
    -configuration Release -destination "platform=macOS,arch=$(uname -m)" \
    -derivedDataPath "$work/DerivedData" ARCHS="$(uname -m)" ONLY_ACTIVE_ARCH=YES \
    SECRETIVE_BASE_BUNDLE_ID_OSS="$base" DEVELOPMENT_TEAM= \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO PROVISIONING_PROFILE_SPECIFIER= \
    CI_VERSION=0.0.0 CI_BUILD_NUMBER=1 OTHER_SWIFT_FLAGS=-DSECRETIVE_LOCAL build

app="$work/DerivedData/Build/Products/Release/Secretive.app"
codesign --verify --deep --strict "$app"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")" = "$base.Host"
test ! -e "$app/Contents/embedded.provisionprofile"
test ! -e "$app/Contents/Library/LoginItems/SecretAgent.app"
test ! -e "$app/Contents/XPCServices/SecretiveUpdater.xpc"
for bundle in "$app" "$app"/Contents/XPCServices/*.xpc; do
    entitlements=$(codesign -d --entitlements - "$bundle")
    if [[ "$entitlements" == *com.apple.security.get-task-allow* ||
          "$entitlements" == *keychain-access-groups* ]]; then
        echo "Unexpected signing entitlements on $bundle" >&2
        exit 1
    fi
    # Only the known_hosts reader runs outside the sandbox, as in the upstream app.
    if [[ "$bundle" != */SecretAgentHostsfileReader.xpc && "$entitlements" != *com.apple.security.app-sandbox* ]]; then
        echo "Missing sandbox on $bundle" >&2
        exit 1
    fi
done

if [[ "$base" == local.secretive.test ]]; then
    exe="$app/Contents/MacOS/Secretive"
    "$exe" "$HOME" check-location
    trap '"$exe" cleanup' EXIT
    "$exe" cleanup
    "$exe" "$1" create
    "$exe" stage-legacy
    "$exe" "$1" migrate
    "$exe" "$1" verify
    if [[ "$1" != --test-locked ]]; then
        "$exe" check-review
    fi
    if [[ "$1" == --test-focus ]]; then
        "$exe" check-switch
        "$exe" check-prompt
    fi
    /usr/bin/python3 Local/sign.py "$exe"
    "$exe" "$1" check-deletion
elif [[ ${1:-} == --install ]]; then
    dest="$HOME/Applications/Secretive Local.app"
    mkdir -p "$HOME/Applications"
    if [[ -e "$dest" || -L "$dest" ]]; then
        echo "Quit Secretive Local and move the previous app aside before installing." >&2
        exit 1
    fi
    ditto "$app" "$dest"
    codesign --verify --deep --strict "$dest"
    echo "Installed $dest"
else
    echo "Built $app"
fi
