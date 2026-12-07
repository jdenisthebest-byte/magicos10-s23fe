#!/system/bin/sh
# Mount the stock NFC app, its JNI and matching framework in the guest only.
set -eu
stage=$1
root=$2
bb=$3
marker="$stage/samsung_nfc_ready"
rm -f "$marker"
[ "${ONEOS_GUEST_R11Q_NFC:-1}" = 1 ] || exit 0
[ "$(getprop ro.product.vendor.device)" = r11q ] || exit 0
[ -c /dev/pn547 ] || exit 0

stock_app=/system/priv-app/NfcNci/NfcNci.apk
stock_framework=/system/framework/framework-nfc.jar
stock_permissions=/system/etc/permissions/NfcNci.xml
guest_framework="$root/system/framework/framework-nfc.jar"
guest_permissions="$root/system/etc/permissions/com.android.nfc_extras.xml"
donor_app="$root/system/app/NfcNci_45"
priv_app="$root/system/priv-app"
patched="$stage/SamsungNfcFramework.jar"
for path in "$stock_app" "$stock_framework" "$stock_permissions" "$guest_framework" "$guest_permissions" "$patched"; do
    [ -f "$path" ] && [ "$("$bb" readlink -f "$path")" = "$path" ] || exit 0
done
for path in "$priv_app" "$donor_app"; do
    [ -d "$path" ] && [ "$("$bb" readlink -f "$path")" = "$path" ] || exit 0
done
[ ! -e "$priv_app/NfcNci" ] || exit 0
[ "$("$bb" sha256sum "$stock_framework" | "$bb" cut -d ' ' -f 1)" = 7ed1f3aeeefa3fde6006fca07787bfedacae78fd000d8baf815ce3e4de70df1a ] || exit 0
[ "$("$bb" sha256sum "$stock_app" | "$bb" cut -d ' ' -f 1)" = 97ef15a197a61a78a6693e6feba02a5da123e7c9339b15a1551548962ad16b06 ] || exit 0

temp=$("$bb" mktemp -d "$stage/nfc-r11q.XXXXXX")
farm="$temp/priv-app"
original="$temp/original"
mounted_priv=0
mounted_original=0
mounted_tmp=0
mounted_framework=0
mounted_permissions=0
hidden_donor=0
cleanup() {
    [ "$hidden_donor" = 0 ] || "$bb" umount -l "$donor_app" || true
    [ "$mounted_permissions" = 0 ] || "$bb" umount -l "$guest_permissions" || true
    [ "$mounted_framework" = 0 ] || "$bb" umount -l "$guest_framework" || true
    [ "$mounted_priv" = 0 ] || "$bb" umount -l "$priv_app" || true
    [ "$mounted_original" = 0 ] || "$bb" umount -l "$original" || true
    [ "$mounted_tmp" = 0 ] || "$bb" umount -l "$temp" || true
    rmdir "$temp" 2>/dev/null || true
}
trap cleanup EXIT

"$bb" mount -t tmpfs -o size=12m,mode=755 tmpfs "$temp"
mounted_tmp=1
"$bb" mount --make-private "$temp"
mkdir -p "$farm/NfcNci/lib/arm64" "$original"
cp "$stock_app" "$farm/NfcNci/NfcNci.apk"
for lib in libnfc_nci_jni.so libnfc_vendor_extn.so libnfc_prop_extn.so; do
    cp "/system/lib64/$lib" "$farm/NfcNci/lib/arm64/$lib"
done
chmod 644 "$farm/NfcNci/NfcNci.apk" "$farm/NfcNci/lib/arm64/"*.so

# Preserve the guest's NFC extension libraries and add the stock app grants.
"$bb" awk '
    NR == FNR {
        if (/<privapp-permissions package="com.android.nfc">/) inside=1
        if (inside) grants=grants $0 "\n"
        if (/<\/privapp-permissions>/ && inside) { inside=0; blocks++ }
        next
    }
    /<\/permissions>/ { printf "%s", grants; added++ }
    { print }
    END { if (blocks != 1 || added != 1) exit 1 }
' "$stock_permissions" "$guest_permissions" > "$temp/NfcNci.xml"
chmod 644 "$temp/NfcNci.xml"

# The r11q kernel refuses overlayfs on some guest system mounts. Keep each
# existing package as a read-only bind and add only the stock NFC directory.
"$bb" mount --rbind "$priv_app" "$original"
mounted_original=1
"$bb" mount --make-rprivate "$original"
for entry in "$original"/* "$original"/.[!.]*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    target="$farm/${entry##*/}"
    if [ -L "$entry" ]; then
        "$bb" cp -P "$entry" "$target"
    elif [ -d "$entry" ]; then
        mkdir "$target"
    else
        : > "$target"
    fi
done
"$bb" chcon -R u:object_r:system_file:s0 "$farm"
"$bb" chcon u:object_r:system_file:s0 "$temp/NfcNci.xml" "$patched"
"$bb" mount --bind "$farm" "$priv_app"
mounted_priv=1
for entry in "$original"/* "$original"/.[!.]*; do
    [ -e "$entry" ] && [ ! -L "$entry" ] || continue
    "$bb" mount --rbind "$entry" "$priv_app/${entry##*/}"
done
"$bb" mount -o remount,bind,ro "$priv_app"
"$bb" mount -o bind,ro "$patched" "$guest_framework"
mounted_framework=1
"$bb" mount -o bind,ro "$temp/NfcNci.xml" "$guest_permissions"
mounted_permissions=1
"$bb" mount -t tmpfs -o ro,size=4k,mode=755 tmpfs "$donor_app"
hidden_donor=1
touch "$marker"
trap - EXIT
echo "NFC: mounted Samsung app, JNI and framework in the guest"
