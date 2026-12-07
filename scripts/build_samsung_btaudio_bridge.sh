#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
sdk="${ANDROID_HOME:-$HOME/Android/Sdk}"
source_dir="$root/compat_layer/07_bluetooth_adapter"
out="$root/work/btaudio-bridge"
mkdir -p "$out/classes" "$out/stubs" "$out/dex"
android="$sdk/platforms/android-36/android.jar"
"$root/tools/jdk/javac" -source 17 -target 17 -cp "$android" -d "$out/stubs" "$source_dir"/stubs/android/os/*.java
"$root/tools/jdk/javac" -source 17 -target 17 -cp "$android:$out/stubs" -d "$out/classes" \
    "$source_dir/SamsungBluetoothAudioBridge.java"
mapfile -t classes < <(find "$out/classes" -name '*.class' | sort)
"$sdk/build-tools/36.0.0/d8" --min-api 31 --lib "$android" --lib "$out/stubs" \
    --output "$out/dex" "${classes[@]}"
install -m 0644 "$out/dex/classes.dex" "$root/container_runtime/SamsungBluetoothAudioBridge.dex"
