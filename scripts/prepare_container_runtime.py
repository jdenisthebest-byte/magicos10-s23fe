#!/usr/bin/env python3
"""Stage and isolate the container runtime for MagicOS 10 under /data/local/tmp/magicos10.

Rewrites stage paths from /data/local/tmp/oneos to /data/local/tmp/magicos10 so the
user's existing OxygenOS 16 stage at /data/local/tmp/oneos is never touched or modified.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ONEOS_ASSETS = PROJECT_ROOT / "refs" / "OneOS" / "switcher" / "assets"
OUT_DIR = PROJECT_ROOT / "container_runtime"

SCRIPT_FILES = [
    "oneos_switch.sh",
    "guest_prepare.sh",
    "guest_start.sh",
    "guest_props.sh",
    "guest_runtime.sh",
    "return_to_oneui.sh",
    "libsec-ril-patch.sh",
    "check_host_apex.sh",
    "bridges.sh",
    "boot_status.sh",
    "fold8_coloros.sh",
    "fold8_pixel.sh",
    "guest_google.sh",
]

BINARY_AND_DEX_FILES = [
    ("zygote_exec", 0o755),
    ("guest_root", 0o755),
    ("oneos_essential_key", 0o755),
    ("oneos_btaudio", 0o755),
    ("OneOSBootStatus.dex", 0o644),
    ("OneOSEdmStub.dex", 0o644),
    ("OneOSOverlayDimen.dex", 0o644),
    ("oneos_boot_icon.png", 0o644),
]

REPLACEMENTS = [
    ("/data/local/tmp/oneos_verified_overlays", "/data/local/tmp/magicos10_verified_overlays"),
    ("/data/local/tmp/oneos_logs", "/data/local/tmp/magicos10_logs"),
    ("/data/local/tmp/oneos-angle.log", "/data/local/tmp/magicos10-angle.log"),
    ("/data/local/tmp/oneos", "/data/local/tmp/magicos10"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def apply_magicos_properties(name: str, text: str) -> str:
    """Set MagicOS hardware compatibility props during the session."""
    if name != "guest_props.sh":
        return text
    anchor = '    if [ "${ONEOS_GUEST_BT_OFFLOAD:-0}" = 0 ] && [ "$GUEST_OPLUS" = 0 ]; then\n'
    bt_fix = (
        '    # MagicOS 10 S23 FE: disable BQR controller events (prevents Samsung BT crash) and A2DP offload.\n'
        '    if [ "${ONEOS_GUEST_BT_BQR_DISABLE:-1}" = 1 ]; then\n'
        '        for kv in persist.vendor.bluetooth.bqr.event_mask=0 persist.bluetooth.a2dp_offload.disabled=true; do\n'
        '            k=${kv%%=*}; val=${kv#*=}\n'
        '            if grep -qxF "$k" "$HOST"; then\n'
        '                hv=$(getprop "$k")\n'
        '                if [ "$hv" != "$val" ] && "$RP" -n "$k" "$val" 2>/dev/null; then\n'
        '                    echo "$k=$hv" >> "$OVR"\n'
        '                    echo "guest_props: $k=$hv overridden to $val for MagicOS BT stability"\n'
        '                fi\n'
        '            else\n'
        '                sed -i "/^$(printf \'%s\' "$k" | sed \'s/[.]/\\\\./g\')=/d" "$NEW"\n'
        '                echo "$k=$val" >> "$NEW"\n'
        '            fi\n'
        '        done\n'
        '        sed -i "/^ro\\.bluetooth\\.a2dp_offload\\.supported=/d" "$NEW"\n'
        '        echo "ro.bluetooth.a2dp_offload.supported=false" >> "$NEW"\n'
        '    fi\n'
    )
    if anchor not in text:
        raise SystemExit("guest_props.sh anchor for BT fix not found")
    display_fix = r'''    # MagicOS's selector aborts on an unsupported layer vote while computing
    # per-app overrides on Samsung's panel. Keep normal display mode selection.
    key=ro.surface_flinger.enable_frame_rate_override
    if grep -qxF "$key" "$HOST"; then
        hv=$(getprop "$key")
        if [ "$hv" != false ] && "$RP" -n "$key" false; then
            echo "$key=$hv" >> "$OVR"
        fi
    else
        sed -i '/^ro\.surface_flinger\.enable_frame_rate_override=/d' "$NEW"
        echo "$key=false" >> "$NEW"
    fi
    echo "guest_props: $key disabled for MagicOS"
'''
    nfc_fix = r'''    # Both Package Manager and the NFC app check nfc.node before
    # enabling NFC. HONOR's default /dev/pn544 is absent on the S23 FE.
    if [ "$(getprop ro.product.vendor.device)" = r11q ] &&
       [ -c /dev/pn547 ] &&
       [ -f /vendor/etc/vintf/manifest/nxp.android.hardware.nfc@1.2-service.xml ]; then
        # Without HONOR's chip sysfs entry the app loads the generic NXP JNI.
        # Avoid starting the persistent app if the guest lacks that backend.
        if [ ! -f "$STAGE/samsung_nfc_ready" ] && [ ! -r "$ROOTFS/system/lib64/libnfc_nci_jni.so" ]; then
            echo "guest_props: NFC needs the guest's generic NXP JNI backend"
        else
            key=nfc.node
            sed -i '/^nfc\.node=/d' "$NEW"
            if ! grep -qxF "$key" "$HOST"; then
                echo "$key=/dev/pn547" >> "$NEW"
            else
                hv=$(getprop "$key")
                if [ "$hv" != /dev/pn547 ] && "$RP" -n "$key" /dev/pn547; then
                    echo "$key=$hv" >> "$OVR"
                fi
            fi
        fi
    fi
'''
    return text.replace(anchor, display_fix + nfc_fix + bt_fix + anchor, 1)


def apply_magicos_apex_preflight(name: str, text: str) -> str:
    if name == "guest_prepare.sh":
        text = text.replace(
            "for f in com.android.${NAME}.apex com.android.${NAME}.capex",
            'for f in "${TARGET}.apex" "${TARGET}.capex"',
        )
        anchor = 'mount_payload "sdkext" "com.android.sdkext"'
        if text.count(anchor) != 1:
            raise SystemExit("guest_prepare.sh anchor for the HONOR APEX not found")
        return text.replace(
            anchor,
            anchor + '\n# The donor contributes both boot and system-server classpath jars here.\n'
            'mount_payload "hnextservices" "com.hihonor.hnextservices"\n'
            '# Qualcomm performance JNI registers classes from these donor APEXes.\n'
            'mount_payload "qperformance" "com.android.qperformance"\n'
            'mount_payload "uxperformance" "com.android.uxperformance"',
        )
    if name != "oneos_switch.sh":
        return text
    anchor = '    # The ways back to One UI and the session log cannot be switched off from'
    check = """    for need in check-magicos-apex.sh magicos-apex.list libinputflinger_patched.so services-magic_patched.jar framework-magic_patched.jar; do
        awk -v n="$need" '$2 == n { found = 1 } END { exit !found }' "$SUMS" || refuse "missing $need; stage the MagicOS runtime again"
    done
    APEX_CHECK=$(/system/bin/sh "$STAGE/check-magicos-apex.sh" "$STAGE") || refuse "$APEX_CHECK"
"""
    if text.count(anchor) != 1:
        raise SystemExit("oneos_switch.sh anchor for MagicOS APEX preflight not found")
    return text.replace(anchor, check + anchor)


def apply_magicos_apex_linker(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    start = text.index('GLD="$ROOTFS/linkerconfig/ld.config.txt"')
    end = text.index("\n# Wi-Fi (run 41):", start)
    block = text[start:end]
    begin = block.index("    if $BB awk '\n")
    rewrite = block[begin:block.rindex("\nfi")]
    rewrite = rewrite.replace('$STAGE/ld.config.guest.txt', '$LINKER_OUT.txt')
    rewrite = rewrite.replace('$STAGE/ld.config.guest.log', '$LINKER_OUT.log')
    rewrite = rewrite.replace('ld.config.guest.req', 'ld.config.guest.active')
    updated = '''rewrite_guest_linker() {
    GLD="$1"
    LINKER_OUT="$2"
    $BB umount -l "$GLD" 2>/dev/null || true
''' + rewrite + '''
}
if [ -s "$STAGE/oneos-apex-requires.txt" ] && [ -s "$STAGE/payload_loops" ]; then
    $BB awk 'NR == FNR { m[$1] = 1; next } ($1 in m) { $1 = ""; sub(/^ /, ""); print }' \\
        "$STAGE/payload_loops" "$STAGE/oneos-apex-requires.txt" > "$STAGE/ld.config.guest.req"
    cp "$STAGE/ld.config.guest.req" "$STAGE/ld.config.guest.active"
    if [ -s "$STAGE/ld.config.guest.active" ] && [ -f "$ROOTFS/linkerconfig/ld.config.txt" ]; then
        rewrite_guest_linker "$ROOTFS/linkerconfig/ld.config.txt" "$STAGE/ld.config.guest"
        # Executables from APEXes can use their own linker configuration.
        # Their default namespace also needs the defining module's libraries.
        for config in "$ROOTFS"/linkerconfig/com.*/ld.config.txt; do
            [ -f "$config" ] || continue
            module=${config%/ld.config.txt}
            module=${module##*/}
            cp "$STAGE/ld.config.guest.req" "$STAGE/ld.config.guest.active"
            if grep -q "^$module " "$STAGE/payload_loops"; then
                $BB awk -v ns="$(printf %s "$module" | tr . _)" '$1 == ns { $1 = "default"; print }' \\
                    "$STAGE/ld.config.guest.req" >> "$STAGE/ld.config.guest.active"
            fi
            rewrite_guest_linker "$config" "$STAGE/ld.config.guest.$module"
        done
    fi
fi
'''
    # libnativeloader consults a separate JNI allowlist when loading a library
    # from the classloader created for an APEX's SystemServer jar.
    updated += '''
JCFG="$ROOTFS/linkerconfig/apex.libraries.config.txt"
if [ -s "$STAGE/oneos-apex-jni.txt" ] && [ -s "$STAGE/payload_loops" ] && [ -f "$JCFG" ]; then
    $BB awk 'NR == FNR { mounted[$1] = 1; next } $1 in mounted { print $2, $3 }' \\
        "$STAGE/payload_loops" "$STAGE/oneos-apex-jni.txt" > "$STAGE/apex.jni.guest"
    if [ -s "$STAGE/apex.jni.guest" ]; then
        JOUT="$STAGE/apex.libraries.guest.txt"
        $BB awk 'NR == FNR { jni[$1] = $2; next }
                 $1 == "jni" && $2 in jni { next }
                 { print }
                 END { for (ns in jni) print "jni", ns, jni[ns] }' \\
            "$STAGE/apex.jni.guest" "$JCFG" > "$JOUT" &&
            chmod 644 "$JOUT" &&
            $BB mount --bind "$JOUT" "$JCFG" ||
                { echo "ERROR: could not install the guest APEX JNI exports"; exit 3; }
        echo "MagicOS: bound guest APEX JNI exports"
    fi
fi
'''
    return text[:start] + updated + text[end:]


def hide_magicos_pictorial(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    anchor = "# OneOS: make every mount under the rootfs private."
    hide = '''# SystemUI's magazine controller calls itself during initialization when
# the optional HnPictorial package advertises its V3 feature.
PICTORIAL="$ROOTFS/system/app/HnPictorial"
if [ -d "$PICTORIAL" ]; then
    $BB mount -t tmpfs -o ro,size=4k,mode=755 tmpfs "$PICTORIAL" ||
        { echo "ERROR: could not hide the guest's HnPictorial app"; exit 3; }
    echo "MagicOS: masked HnPictorial to avoid the SystemUI initialization crash"
fi

'''
    if text.count(anchor) != 1:
        raise SystemExit("guest_prepare.sh anchor for the MagicOS magazine mask not found")
    return text.replace(anchor, hide + anchor, 1)


def apply_magicos_guest_libraries(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    anchor = "# KernelSU in the guest (0.4.39): the host-side helpers"
    bind = '''MAGIC_SERVICES="$ROOTFS/system/framework/services-magic.jar"
MAGIC_PATCH="$STAGE/services-magic_patched.jar"
if [ ! -f "$MAGIC_SERVICES" ] || [ "$($BB readlink -f "$MAGIC_SERVICES")" != "$MAGIC_SERVICES" ] ||
   [ ! -f "$MAGIC_PATCH" ] || [ -L "$MAGIC_PATCH" ] ||
   ! $BB mount --bind "$MAGIC_PATCH" "$MAGIC_SERVICES"; then
    echo "ERROR: could not bind the guest HONOR networking compatibility jar"
    exit 3
fi
echo "MagicOS: disabled unsupported HONOR OEM netd requests"

# Align the initial VoLTE preference with the carrier's configured default.
IMS_FRAMEWORK="$ROOTFS/system/framework/framework-magic.jar"
IMS_PATCH="$STAGE/framework-magic_patched.jar"
if [ ! -f "$IMS_FRAMEWORK" ] || [ "$($BB readlink -f "$IMS_FRAMEWORK")" != "$IMS_FRAMEWORK" ] ||
   [ ! -f "$IMS_PATCH" ] || [ -L "$IMS_PATCH" ] ||
   ! $BB mount --bind "$IMS_PATCH" "$IMS_FRAMEWORK"; then
    echo "ERROR: could not bind the guest HONOR VoLTE compatibility jar"
    exit 3
fi

# The donor touch VRR hook waits for HONOR's AGPService with input locked.
VRR_LIB="$ROOTFS/system/lib64/libinputflinger.so"
VRR_PATCH="$STAGE/libinputflinger_patched.so"
if [ ! -f "$VRR_LIB" ] || [ "$($BB readlink -f "$VRR_LIB")" != "$VRR_LIB" ] ||
   [ ! -f "$VRR_PATCH" ] || [ -L "$VRR_PATCH" ] ||
   ! $BB mount --bind "$VRR_PATCH" "$VRR_LIB"; then
    echo "ERROR: could not bind the guest input VRR compatibility library"
    exit 3
fi
echo "MagicOS: bypassed the HONOR input VRR service lookup"

'''
    if text.count(anchor) != 1:
        raise SystemExit("guest_prepare.sh anchor for the MagicOS input patch not found")
    return text.replace(anchor, bind + anchor, 1)


def apply_magicos_hardware_paths(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    anchor = "# Pixel guest only (an image with oplus-services.jar is ColorOS, unchanged)."
    block = '''# HONOR Bluetooth probes /data/log/bt during native startup.
no_symlink "log/bt"
BT_LOG="$STAGE/data/log"
if ! mkdir -p "$BT_LOG/bt" ||
   ! $BB chown 1000:1007 "$BT_LOG" ||
   ! $BB chmod 0775 "$BT_LOG" ||
   ! $BB chown 1002:1002 "$BT_LOG/bt" ||
   ! $BB chmod 0770 "$BT_LOG/bt"; then
    echo "ERROR: could not prepare guest Bluetooth log directory"
    exit 3
fi
$BB chcon u:object_r:dumplog_data_file:s0 "$BT_LOG" "$BT_LOG/bt" 2>/dev/null || true

'''
    if text.count(anchor) != 1:
        raise SystemExit("guest_prepare.sh anchor for the guest Bluetooth directory not found")
    return text.replace(anchor, block + anchor, 1)


def apply_magicos_ims_fallback(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    disabled = '''            elif [ $SEC_IMS = 1 ]; then
                SEC_IMS=0; rm -f "$STAGE/data/oneos_sec_ims"
                echo "Samsung IMS in the guest: off (overlay on $GUEST_SYSTEM_EXT refused)"
'''
    deferred = '''            elif [ $SEC_IMS = 1 ]; then
                echo "Samsung IMS in the guest: trying the system_ext bind fallback"
'''
    # Copy only the directory levels that need new IMS entries. Bind the
    # existing child trees from the original read-only guest image.
    helper = '''        magicos_ims_farm_dir() {
            local src="$1" dst="$2" child target
            mkdir -p "$dst" || return 1
            for child in "$src"/* "$src"/.[!.]*; do
                [ -e "$child" ] || [ -L "$child" ] || continue
                target="$dst/${child##*/}"
                if [ -L "$child" ]; then
                    cp -P "$child" "$target" || return 1
                    continue
                fi
                if [ "$dst" = "$GUEST_SYSTEM_EXT/etc" ] && [ "${child##*/}" = permissions ]; then
                    magicos_ims_farm_dir "$child" "$target" || return 1
                    continue
                fi
                if [ -d "$child" ]; then
                    mkdir -p "$target" || return 1
                else
                    : > "$target" || return 1
                fi
                $BB mount --bind "$child" "$target" || return 1
            done
        }
'''
    farm = '        if [ ! -d "$GUEST_SYSTEM_EXT/apex" ] && [ -d /system_ext/apex ]'
    mount = '                        if $BB mount --bind "$e" "$GUEST_SYSTEM_EXT/${e##*/}"; then'
    merge = '''                        if [ "$SEC_IMS" = 1 ]; then
                            case "${e##*/}" in
                                priv-app|framework|lib64|etc)
                                    magicos_ims_farm_dir "$e" "$GUEST_SYSTEM_EXT/${e##*/}" ||
                                        { fok=0; break; }
                                    fn=$((fn + 1))
                                    continue ;;
                            esac
                        fi
'''
    success = '                echo "system_ext without overlayfs: $fn entries'
    start_ims = '''                if [ "$SEC_IMS" = 1 ] && sec_ims_bind; then
                    SECIMS_BOUND=1
                fi
'''
    for anchor, value in (
        (disabled, deferred), (farm, helper + farm), (mount, merge + mount),
        (success, start_ims + success),
    ):
        if text.count(anchor) != 1:
            raise SystemExit("guest_prepare.sh anchor for Samsung IMS bind fallback not found")
        text = text.replace(anchor, value, 1)
    return text


def apply_magicos_apn_seed(name: str, text: str) -> str:
    if name != "oneos_switch.sh":
        return text
    anchor = "            # SIM attach APN (run 42)."
    if text.count(anchor) != 1:
        raise SystemExit("oneos_switch.sh anchor for the MagicOS APN seed not found")
    job = r'''            if [ \"${ONEOS_GUEST_APN:-1}\" = 1 ] && [ -s $STAGE/host_pref_apn ]; then
                ( sleep 15
                  while read -r slot mcc mnc apn rest; do
                      [ -z \"\$rest\" ] || continue
                      timeout 20 $BB nsenter -t \$PID -m /system/bin/sh /data/oneos_genv.sh \
                          /system/bin/sh -s -- \"\$slot\" \"\$mcc\" \"\$mnc\" \"\$apn\" \
                          < $STAGE/seed-guest-apn.sh
                  done < $STAGE/host_pref_apn
                ) </dev/null &
            fi
'''
    return text.replace(anchor, job + anchor, 1)


def apply_magicos_play_store(name: str, text: str) -> str:
    if name != "guest_google.sh":
        return text
    selection = '    if grep -q -E \'"set": *"lineage"\''
    store_only = '''    if [ "${ONEOS_GUEST_PLAY_STORE_ONLY:-0}" = 1 ]; then
        STORE_ONLY=1
        return 0
    fi
'''
    app_dirs = '    for d in "$ROOTFS/my_product/priv-app" "$PRODUCT/priv-app"; do'
    if text.count(selection) != 1 or text.count(app_dirs) != 1:
        raise SystemExit("guest_google.sh anchors for the MagicOS Play Store not found")
    return text.replace(selection, store_only + selection, 1).replace(
        app_dirs, '    for d in "$ROOTFS/system/priv-app" "$ROOTFS/my_product/priv-app" "$PRODUCT/priv-app"; do', 1
    ).replace(" (read-only; Play services from the image's payload)", " (read-only; Play services from the guest image)")


def apply_magicos_voice_audio_policy(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    anchor = '            if [ "$APM_ADDED" = 1 ]; then'
    policy = '''            if [ "$(getprop ro.product.vendor.device)" = r11q ] &&
               ! $BB grep -q AUDIO_DEVICE_IN_TELEPHONY_RX "$GAPM" &&
               $BB grep -q AUDIO_DEVICE_IN_TELEPHONY_RX /vendor/etc/audio_policy_configuration_base.xml &&
               $BB awk '
                /<module .*name="primary"/ { primary = 1 }
                primary && /<item>Voice Call Mic<\\/item>/ {
                    print
                    print "                <item>Telephony Tx</item>"
                    attached = 1
                    next
                }
                primary && /<\\/mixPorts>/ {
                    print "                <mixPort name=\\"voice_tx\\" role=\\"source\\"><profile name=\\"\\" format=\\"AUDIO_FORMAT_PCM_16_BIT\\" samplingRates=\\"8000 16000 48000\\" channelMasks=\\"AUDIO_CHANNEL_OUT_MONO AUDIO_CHANNEL_OUT_STEREO\\"/></mixPort>"
                    mix = 1
                }
                primary && /<\\/devicePorts>/ {
                    print "                <devicePort tagName=\\"Telephony Tx\\" type=\\"AUDIO_DEVICE_OUT_TELEPHONY_TX\\" role=\\"sink\\"><profile name=\\"\\" format=\\"AUDIO_FORMAT_PCM_16_BIT\\" samplingRates=\\"8000 16000\\" channelMasks=\\"AUDIO_CHANNEL_OUT_MONO AUDIO_CHANNEL_OUT_STEREO\\"/></devicePort>"
                    ports = 1
                }
                primary && /AUDIO_DEVICE_IN_VOICE_CALL/ { input = 1 }
                primary && /<\\/routes>/ {
                    print "                <route sink=\\"Telephony Tx\\" sources=\\"voice_tx\\" type=\\"mix\\"/>"
                    route = 1
                }
                primary && /<\\/module>/ { primary = 0 }
                { print }
                END { if (!(attached && mix && ports && input && route)) exit 1 }
               ' "$GAPM_OV/audio_policy_configuration.xml" > "$GAPM_OV/voice-route.xml" &&
               mv "$GAPM_OV/voice-route.xml" "$GAPM_OV/audio_policy_configuration.xml"; then
                APM_ADDED=1
                APM_NOTE="added Samsung modem voice ports to the guest policy"
            fi
'''
    start = text.index('        if mount | grep -q " $GAPM_OV " && apm_copy "$GAPM"')
    end = text.index(anchor, start)
    return text[:end] + policy + text[end:]


def apply_magicos_nfc_library(name: str, text: str) -> str:
    if name != "guest_prepare.sh":
        return text
    anchor = '# KernelSU in the guest (0.4.39): the host-side helpers'
    block = r'''# The HONOR secure-element app uses this donor framework jar as a shared library.
NFC_PERMS="$ROOTFS/system/etc/permissions/com.android.nfc_extras.xml"
NFC_JAR="$ROOTFS/system/framework/com.hihonor.nfc.jar"
if [ -f "$NFC_JAR" ] && [ -f "$NFC_PERMS" ] &&
   [ "$($BB readlink -f "$NFC_PERMS")" = "$NFC_PERMS" ]; then
    NFC_XML="$($BB mktemp "$STAGE/tmp/nfc-permissions.XXXXXX")"
    if [ -n "$NFC_XML" ] &&
       $BB awk '
           /<\/permissions>/ {
               print "    <library name=\"com.hihonor.nfc\" file=\"/system/framework/com.hihonor.nfc.jar\"/>"
               inserted++
           }
           { print }
           END { if (inserted != 1) exit 1 }
       ' "$NFC_PERMS" > "$NFC_XML" &&
       chmod 644 "$NFC_XML" &&
       $BB chcon u:object_r:system_file:s0 "$NFC_XML" &&
       $BB mount --bind "$NFC_XML" "$NFC_PERMS"; then
        echo "MagicOS: registered the guest HONOR NFC library"
    else
        echo "MagicOS: could not register the guest HONOR NFC library"
    fi
fi

'''
    block += r'''if [ -f "$STAGE/prepare-samsung-nfc.sh" ]; then
    /system/bin/sh "$STAGE/prepare-samsung-nfc.sh" "$STAGE" "$ROOTFS" "$BB" ||
        echo "NFC: Samsung guest compatibility mounts failed"
fi

'''
    if text.count(anchor) != 1:
        raise SystemExit("guest_prepare.sh anchor for the MagicOS NFC library not found")
    return text.replace(anchor, block + anchor, 1)


def apply_samsung_hidl_audio(name: str, text: str) -> str:
    if name == "guest_prepare.sh":
        anchor = '            if [ "$APM_ADDED" = 1 ]; then'
        variant = r'''            # Stage the media output policy. The switch activates it only
            # after the HIDL bridge reports that its factory registered.
            if [ "$(getprop ro.product.vendor.device)" = r11q ] &&
               [ "${ONEOS_GUEST_R11Q_BT_AUDIO:-1}" = 1 ] &&
               [ -f "$STAGE/SamsungBluetoothAudioBridge.dex" ] &&
               [ -f /vendor/lib64/hw/audio.bluetooth.default.so ] &&
               [ -r /vendor/etc/bluetooth_audio_policy_configuration.xml ] &&
               $BB awk '
                   FNR == NR {
                       if (/<module name="bluetooth"/) in_module = 1
                       if (in_module) {
                           if (/samplingRates=|channelMasks=/) gsub(/,/, " ")
                           bt = bt $0 "\n"
                       }
                       if (/<\/module>/ && in_module) { complete++; in_module = 0 }
                       next
                   }
                   /<\/modules>/ { printf "%s", bt; added++ }
                   { print }
                   END { if (complete != 1 || added != 1) exit 1 }
               ' /vendor/etc/bluetooth_audio_policy_configuration.xml \
                   "$GAPM_OV/audio_policy_configuration.xml" > "$GAPM_OV/r11q-a2dp.xml.tmp" &&
               mv "$GAPM_OV/r11q-a2dp.xml.tmp" "$GAPM_OV/r11q-a2dp.xml"; then
                APM_ADDED=1
            fi
'''
        if text.count(anchor) != 1:
            raise SystemExit("Guest audio policy hook for r11q Bluetooth not found")
        return text.replace(anchor, variant + anchor, 1)
    if name == "oneos_switch.sh":
        anchor = "# Same handover for wifi."
        switch = r'''# r11q uses Samsung's HIDL factory. Expose the AOSP HIDL 2.0
# software A2DP interface for the guest and retain Samsung's host factory.
R11Q_APM="$STAGE/guest_apm"
R11Q_BT_MANIFEST=/vendor/etc/vintf/manifest_taro.xml
if [ "${ONEOS_GUEST_R11Q_BT_AUDIO:-1}" = 1 ] &&
   [ "$(getprop ro.product.vendor.device)" = r11q ] &&
   [ -s "$R11Q_APM/r11q-a2dp.xml" ] &&
   [ ! -e "$STAGE/bt_bridge_vintf" ] &&
   grep -q 'ISehBluetoothAudioProvidersFactory' "$R11Q_BT_MANIFEST" &&
   [ "$(grep -c '</manifest>' "$R11Q_BT_MANIFEST")" = 1 ] &&
   ! grep -q 'android.hardware.bluetooth.audio' "$R11Q_BT_MANIFEST"; then
    R11Q_BT_COPY="$STAGE/oneos_bt_vintf.xml"
    $BB awk '/<\/manifest>/ {
        print "    <hal format=\"hidl\">"
        print "        <name>android.hardware.bluetooth.audio</name>"
        print "        <transport>hwbinder</transport>"
        print "        <fqname>@2.0::IBluetoothAudioProvidersFactory/default</fqname>"
        print "    </hal>"
    } { print }' "$R11Q_BT_MANIFEST" > "$R11Q_BT_COPY"
    if chmod 644 "$R11Q_BT_COPY" &&
       chcon u:object_r:vendor_configs_file:s0 "$R11Q_BT_COPY" &&
       $BB mount -o bind,ro "$R11Q_BT_COPY" "$R11Q_BT_MANIFEST"; then
        echo "$R11Q_BT_MANIFEST" > "$STAGE/bt_bridge_vintf"
        touch /apex/apex-info-list.xml
        R11Q_BT_LOG="$STAGE/r11q-btaudio.log"
        CLASSPATH="$STAGE/SamsungBluetoothAudioBridge.dex" $BB nohup /system/bin/app_process \
            /system/bin com.magicos.s23fe.compat.SamsungBluetoothAudioBridge \
            > "$R11Q_BT_LOG" 2>&1 </dev/null &
        R11Q_BT_PID=$!
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$R11Q_BT_PID" 2>/dev/null || break
            grep -q '^Registered AOSP HIDL 2.0' "$R11Q_BT_LOG" && break
            sleep 0.3
        done
        if kill -0 "$R11Q_BT_PID" 2>/dev/null &&
           grep -q '^Registered AOSP HIDL 2.0' "$R11Q_BT_LOG"; then
            echo "$R11Q_BT_PID" > "$STAGE/r11q-btaudio.pid"
            cat "$R11Q_APM/r11q-a2dp.xml" > "$R11Q_APM/audio_policy_configuration.xml"
            echo "Bluetooth audio: Samsung HIDL bridge and guest A2DP policy enabled"
        else
            kill "$R11Q_BT_PID" 2>/dev/null || true
            if $BB umount -l "$R11Q_BT_MANIFEST"; then
                rm -f "$STAGE/bt_bridge_vintf" "$R11Q_BT_COPY"
                touch /apex/apex-info-list.xml
            fi
            echo "Bluetooth audio: Samsung HIDL bridge did not register; see $R11Q_BT_LOG"
        fi
    fi
fi

'''
        if text.count(anchor) != 1:
            raise SystemExit("Switch hook for r11q Bluetooth not found")
        return text.replace(anchor, switch + anchor, 1)
    if name == "return_to_oneui.sh":
        anchor = 'pkill -9 -f "$S/oneos_btaudio" 2>/dev/null || true'
        stop = r'''if [ -f "$S/r11q-btaudio.pid" ]; then
    r11q_bt_pid=$(cat "$S/r11q-btaudio.pid")
    case "$r11q_bt_pid" in
        ''|*[!0-9]*) ;;
        *) if grep -aq 'com.magicos.s23fe.compat.SamsungBluetoothAudioBridge' "/proc/$r11q_bt_pid/cmdline"; then
               kill "$r11q_bt_pid" 2>/dev/null || true
           fi ;;
    esac
    rm -f "$S/r11q-btaudio.pid"
fi
'''
        if text.count(anchor) != 1:
            raise SystemExit("Return hook for r11q Bluetooth not found")
        return text.replace(anchor, stop + anchor, 1)
    return text


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if not ONEOS_ASSETS.is_dir():
        raise SystemExit(f"Missing OneOS assets at {ONEOS_ASSETS}")

    for name in SCRIPT_FILES:
        src = ONEOS_ASSETS / name
        dst = OUT_DIR / name
        text = src.read_text(encoding="utf-8", errors="replace")
        for old, new in REPLACEMENTS:
            text = text.replace(old, new)
        text = apply_magicos_properties(name, text)
        text = apply_magicos_apex_preflight(name, text)
        text = apply_magicos_apex_linker(name, text)
        text = hide_magicos_pictorial(name, text)
        text = apply_magicos_guest_libraries(name, text)
        text = apply_magicos_hardware_paths(name, text)
        text = apply_magicos_ims_fallback(name, text)
        text = apply_magicos_apn_seed(name, text)
        text = apply_magicos_play_store(name, text)
        text = apply_magicos_voice_audio_policy(name, text)
        text = apply_magicos_nfc_library(name, text)
        text = apply_samsung_hidl_audio(name, text)
        dst.write_text(text, encoding="utf-8")
        mode = 0o755 if name.endswith(".sh") else 0o644
        os.chmod(dst, mode)
        # Validate POSIX sh syntax for all .sh scripts except bridges.sh (plain var assignment)
        res = subprocess.run(["sh", "-n", str(dst)], capture_output=True, text=True)
        if res.returncode != 0:
            raise SystemExit(f"Shell syntax error in {dst}: {res.stderr}")
        # Verify zero remaining /data/local/tmp/oneos references
        if "/data/local/tmp/oneos" in text:
            raise SystemExit(f"Unclean path left in {dst}")

    for name, mode in BINARY_AND_DEX_FILES:
        src = ONEOS_ASSETS / name
        dst = OUT_DIR / name
        shutil.copy2(src, dst)
        os.chmod(dst, mode)

    services_jar = OUT_DIR / "services_patched.jar"
    if not services_jar.is_file():
        raise SystemExit(f"Missing {services_jar} — run build/patch of services.jar first")
    os.chmod(services_jar, 0o644)

    framework_jar = OUT_DIR / "framework_patched.jar"
    guard_lines = [
        "# Guarded container jars for MagicOS 10 (BKQ-AN00) on Samsung SM-S711W (r11q)",
        "# guards: gatekeeper pdb apexd appid15000 secims",
        f"{sha256_file(services_jar)}  services_patched.jar",
    ]
    if framework_jar.is_file():
        os.chmod(framework_jar, 0o644)
        guard_lines.append(f"{sha256_file(framework_jar)}  framework_patched.jar")

    guards = OUT_DIR / "guards.txt"
    guards.write_text("\n".join(guard_lines) + "\n", encoding="utf-8")
    os.chmod(guards, 0o644)

    # Emit manifest of runtime files (excludes system.raw; verified on device into files.sha256)
    lines = []
    for p in sorted(OUT_DIR.iterdir()):
        if p.name == "container_manifest.sha256" or not p.is_file():
            continue
        lines.append(f"{sha256_file(p)}  {p.name}")
    (OUT_DIR / "container_manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Prepared {len(lines)} isolated container_runtime assets in {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
