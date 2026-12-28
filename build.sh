#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

SDK=${ANDROID_HOME:-/data/user/0/ai.antigem/files/dev-tools/android-sdk}
BT=$SDK/build-tools/${BUILD_TOOLS:-35.0.0}
AJAR=$SDK/platforms/android-35/android.jar
API=libs/libxposed-api-102.jar
VER=$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' AndroidManifest.xml | head -n1)
OUT=build

rm -rf "$OUT" && mkdir -p "$OUT/classes" "$OUT/dex"

echo '[1/5] javac'
javac -nowarn -Xlint:-options -source 17 -target 17 -encoding UTF-8 \
  -cp "$AJAR:$API" -d "$OUT/classes" $(find src -name '*.java')

echo '[2/5] d8'
java -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 31 --lib "$AJAR" --lib "$API" \
  --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')

echo '[3/5] aapt2'
$BT/aapt2 compile --dir res -o "$OUT/res.zip"
$BT/aapt2 link -I "$AJAR" --manifest AndroidManifest.xml -o "$OUT/base.apk" "$OUT/res.zip"

echo '[4/5] pack dex + META-INF/xposed'
python3 - "$OUT" <<'PY'
import sys, zipfile, shutil
out = sys.argv[1]
shutil.copy(f"{out}/base.apk", f"{out}/unsigned.apk")
with zipfile.ZipFile(f"{out}/unsigned.apk", "a", zipfile.ZIP_DEFLATED) as z:
    z.write(f"{out}/dex/classes.dex", "classes.dex")
    for n in ("module.prop", "java_init.list", "scope.list"):
        z.write(f"xposed/{n}", f"META-INF/xposed/{n}")
PY

echo '[5/5] zipalign + apksigner'
$BT/zipalign -p -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS=${KEYSTORE_PATH:-keystore.jks}
KS_PASS=${KEYSTORE_PASSWORD:-android}
KEY_ALIAS=${KEY_ALIAS:-origincorepatch}
KEY_PASS=${KEY_PASSWORD:-$KS_PASS}
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass "$KS_PASS" -keypass "$KEY_PASS" -alias "$KEY_ALIAS" \
    -keyalg RSA -keysize 2048 -validity 36500 -dname 'CN=OriginCorePatch, O=Fyndae' >/dev/null 2>&1
fi

APK_NAME="OriginCorePatch_v${VER}.apk"
$BT/apksigner sign --ks "$KS" --ks-pass "pass:$KS_PASS" --ks-key-alias "$KEY_ALIAS" --key-pass "pass:$KEY_PASS" \
  --out "releases/$APK_NAME" "$OUT/aligned.apk"
$BT/apksigner verify "releases/$APK_NAME"
echo "OK -> $(pwd)/releases/$APK_NAME"
