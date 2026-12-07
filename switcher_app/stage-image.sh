#!/system/bin/sh
# Called by the switcher with a root-owned stage as its working directory.
set -eu
umask 077
expected=5e8c07d74b9936ab59d6bea3f50ab290ed13d7cc9aafc106c527b4c6f4cc4bf2
src=${1:-}
if [ -z "$src" ] && [ ! -f system.raw ]; then
    for dir in /sdcard/Download /data/local/tmp; do
        for suffix in .img.gz .img; do
            candidate="$dir/MagicOS10_S23FE_r11q$suffix"
            if [ -f "$candidate" ]; then src=$candidate; break 2; fi
        done
    done
fi
img=system.raw
if [ -z "$src" ] && [ -f "$img" ] && [ ! -L "$img" ] &&
    [ -f system.raw.id ] && [ ! -L system.raw.id ] &&
    [ "$(stat -c '%u:%a' "$img" system.raw.id)" = "$(printf '0:600\n0:600')" ]; then
    stamp=$(stat -c '%d:%i:%s:%Y' "$img")
    size=$(stat -c '%s' "$img")
    if [ "$(cat system.raw.id)" = "$size $expected $stamp" ]; then
        echo 'Reused verified MagicOS system image.'
        exit 0
    fi
fi
if [ -n "$src" ]; then
    img=$(mktemp ./system.raw.XXXXXX)
    trap 'rm -f "$img"' EXIT
    case "$src" in
        *.gz) gzip -dc "$src" > "$img" ;;
        *) cat "$src" > "$img" ;;
    esac
elif [ ! -f "$img" ]; then
    echo 'Select the MagicOS image or place it in Download.' >&2
    exit 1
fi
echo "$expected  $img" | sha256sum -c - || {
    echo 'Image verification failed. Select the original MagicOS image and stage again.' >&2
    exit 1
}
chown 0:0 "$img"
chmod 0600 "$img"
if [ "$img" != system.raw ]; then mv -f "$img" system.raw; fi
id=$(mktemp ./system.raw.id.XXXXXX)
trap 'rm -f "$id"' EXIT
printf '%s %s %s\n' "$(stat -c %s system.raw)" "$expected" "$(stat -c '%d:%i:%s:%Y' system.raw)" > "$id"
mv -f "$id" system.raw.id
