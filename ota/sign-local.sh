#!/bin/bash
# Host-side signing for the isolated OTA test only. Never run on a public CI runner.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
: "${XTOOL_PROFILE:?Set path to a personal development provisioning profile}"
: "${XTOOL_IDENTITY:?Set SHA-1 fingerprint of an installed development identity}"
[[ "$XTOOL_IDENTITY" =~ ^[0-9a-fA-F]{40}$ ]] || { echo "Expected certificate fingerprint" >&2; exit 1; }
app="$PWD/build/Payload/XToolTest.app"
[[ -f "$app/XToolTest" ]] || { echo "Build the test first" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
security cms -D -i "$XTOOL_PROFILE" > "$tmp/profile.plist"
python3 - "$tmp/profile.plist" "$tmp/entitlements.plist" "$XTOOL_IDENTITY" <<'PY'
import sys, plistlib, datetime, hashlib
p=plistlib.load(open(sys.argv[1],'rb'))
e=p['Entitlements']
bundle='com.xtoolweb.installtest'
aid=e['application-identifier']
prefix, _, suffix=aid.partition('.')
if suffix != bundle and suffix != '*':
    raise SystemExit('Profile does not authorize test bundle')
if not p.get('ProvisionedDevices') or not e.get('get-task-allow'):
    raise SystemExit('Development device profile required')
if p['ExpirationDate'] <= datetime.datetime.utcnow():
    raise SystemExit('Profile expired')
if sys.argv[3].lower() not in [hashlib.sha1(c).hexdigest() for c in p['DeveloperCertificates']]:
    raise SystemExit('Certificate not authorized by profile')
out={'application-identifier':prefix+'.'+bundle,'get-task-allow':True}
if 'com.apple.developer.team-identifier' in e:
    out['com.apple.developer.team-identifier']=e['com.apple.developer.team-identifier']
with open(sys.argv[2],'wb') as f: plistlib.dump(out,f)
PY
cp "$XTOOL_PROFILE" "$app/embedded.mobileprovision"
codesign --force --sign "$XTOOL_IDENTITY" --entitlements "$tmp/entitlements.plist" --timestamp=none "$app"
codesign --verify --strict "$app"
rm -f build/XToolTest-signed.ipa
(cd build && zip -qr XToolTest-signed.ipa Payload)
echo "Signed test IPA created locally; device installation not verified."
