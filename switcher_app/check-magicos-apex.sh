#!/system/bin/sh
# The caller has verified files.sha256 and system.raw.id.
set -eu
cd "${1:?MagicOS stage directory required}"
# The read-only APEX transaction IDs are specific to the audited Samsung build.
host_framework=a2775f4da819c4ffd49ce50f8065174cba47866c676c31e0d3a0a5c885f80bc5
printf '%s  /system/framework/framework.jar\n' "$host_framework" | sha256sum -c - >/dev/null ||
    { echo 'The One UI framework uses a different APEX interface.'; exit 1; }
[ -f magicos-apex.list ] || { echo 'Missing MagicOS APEX inventory. Stage the runtime again.'; exit 1; }
{
    read -r digest
    read -r size verified rest < system.raw.id
    [ "$digest" = "$verified" ] || { echo 'MagicOS APEX payloads were built for a different system image.'; exit 1; }
    while read -r payload; do
        [ -s "$payload" ] && awk -v p="$payload" '$2 == p { found = 1 } END { exit !found }' files.sha256 ||
            { echo "Missing verified MagicOS APEX payload: $payload. Stage the runtime again."; exit 1; }
    done
} < magicos-apex.list
