#!/system/bin/sh
# Fill the missing Internet profile from a verified One UI APN snapshot.
set -eu
slot=$1 mcc=$2 mnc=$3 apn=$4
case "$slot:$mcc:$mnc" in
    [0-7]:[0-9][0-9][0-9]:[0-9][0-9]|[0-7]:[0-9][0-9][0-9]:[0-9][0-9][0-9]) ;;
    *) exit 1 ;;
esac
case "$apn" in ''|*[!A-Za-z0-9._-]*) exit 1 ;; esac
[ "${#apn}" -le 100 ] || exit 1

carriers=content://telephony/carriers
sub=$(content query --uri content://telephony/siminfo --projection _id --where "sim_id=$slot" |
      sed -n 's/^Row: [0-9]* _id=\([0-9][0-9]*\)$/\1/p')
case "$sub" in ''|*[!0-9]*) exit 1 ;; esac
preferred="$carriers/preferapn/subId/$sub"
pref=$(content query --uri "$preferred" --projection _id 2>&1)
[ "$pref" = 'No result found.' ] || exit 0

where="numeric='$mcc$mnc' AND apn='$apn' AND carrier_enabled=1 AND (type='*' OR ',' || type || ',' LIKE '%,default,%')"
found=$(content query --uri "$carriers" --projection _id --where "$where" 2>&1)
if [ "$found" = 'No result found.' ]; then
    content insert --uri "$carriers" --bind "name:s:$apn" --bind "apn:s:$apn" \
        --bind "numeric:s:$mcc$mnc" --bind "mcc:s:$mcc" --bind "mnc:s:$mnc" \
        --bind type:s:default --bind carrier_enabled:i:1 --bind user_editable:i:1 \
        --bind protocol:s:IPV4V6 --bind roaming_protocol:s:IPV4V6
    found=$(content query --uri "$carriers" --projection _id --where "$where" 2>&1)
fi
id=$(printf '%s\n' "$found" | sed -n 's/^Row: [0-9]* _id=\([0-9][0-9]*\)$/\1/p')
case "$id" in ''|*[!0-9]*) exit 1 ;; esac
content update --uri "$preferred" --bind "apn_id:i:$id"
echo "MagicOS: seeded the missing default APN for guest SIM slot $slot"
