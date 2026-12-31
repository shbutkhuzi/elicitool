#!/usr/bin/env bash
set -euo pipefail

unit=wlan0-ap.service
interface=wlan0
address=192.168.77.1/24
ap_mac=fe:aa:bb:cc:dd:ee

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

write_hostapd_config() {
    printf 'interface=%s\n' "$interface"
    printf 'bssid=%s\n' "$ap_mac"
    cat <<'HOSTAPD_CONFIG'
driver=nl80211
ctrl_interface=/run/hostapd
ssid=elicitool
country_code=FR
ieee80211d=1
ieee80211h=1
hw_mode=a
channel=36
wmm_enabled=1
ieee80211n=1
ht_capab=[HT40+]
ieee80211ac=1
vht_oper_chwidth=1
vht_oper_centr_freq_seg0_idx=42
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=elicitool1234
HOSTAPD_CONFIG
}

cleanup() {
    local pid
    trap '' INT TERM

    while IFS= read -r pid; do
        kill -TERM "$pid" 2>/dev/null || true
    done < <(jobs -pr)

    if (( added_address )); then
        ip address del "$address" dev "$interface" || true
    fi
    wait || true
}

run_ap() {
    local executable addresses hostapd_pid dnsmasq_pid result=0
    local runtime=${RUNTIME_DIRECTORY:?Start this script with the start command}
    local config=$runtime/hostapd.conf

    for executable in ip hostapd dnsmasq; do
        command -v "$executable" >/dev/null || die "Missing command: $executable"
    done

    (umask 077; write_hostapd_config > "$config")

    added_address=0
    stop_requested=0
    trap cleanup EXIT
    # Record ownership of the address before honoring a stop during setup.
    trap 'stop_requested=1' INT TERM
    addresses=$(ip -o -4 address show dev "$interface")
    if ! awk -v address="$address" '$4 == address { found=1 } END { exit !found }' <<< "$addresses"; then
        ip address add "$address" dev "$interface"
        added_address=1
    fi
    trap 'exit 0' INT TERM
    if (( stop_requested )); then exit 0; fi

    hostapd -dd "$config" &
    hostapd_pid=$!

    dnsmasq --no-daemon --conf-file=/dev/null \
        --interface="$interface" --bind-interfaces --port=0 \
        --dhcp-range=192.168.77.10,192.168.77.50,255.255.255.0,1h \
        --dhcp-option=option:router --dhcp-option=option:dns-server \
        --dhcp-leasefile="$runtime/dnsmasq.leases" --log-dhcp &
    dnsmasq_pid=$!

    wait -n "$hostapd_pid" "$dnsmasq_pid" || result=$?
    die "hostapd or dnsmasq exited (status $result). See the AP logs."
}

case ${1:-} in
    start)
        (( EUID == 0 )) || die "Run start with sudo."
        (( $# == 1 )) || die "Usage: $0 start"
        if systemctl is-active --quiet "$unit"; then
            printf 'AP service is already running.\n'
            exit 0
        fi

        if write_hostapd_config | grep -Fxq 'wpa_passphrase=REPLACE_THIS_PASSPHRASE'; then
            die "Edit wpa_passphrase in this script before starting the AP."
        fi
        script=$(realpath -e -- "${BASH_SOURCE[0]}")
        exec systemd-run --unit="$unit" --collect --service-type=exec \
            --property=RuntimeDirectory=wlan0-ap --property=RuntimeDirectoryMode=0700 \
            --property=KillMode=mixed --property=TimeoutStopSec=10s \
            /bin/bash "$script" _run
        ;;
    stop)
        (( EUID == 0 )) || die "Run stop with sudo."
        if [[ $(systemctl show --property=LoadState --value "$unit") == not-found ]]; then
            printf 'AP service is already stopped.\n'
            exit 0
        fi
        exec systemctl stop "$unit"
        ;;
    status)
        exec systemctl status --no-pager "$unit"
        ;;
    logs)
        exec journalctl --unit="$unit" --lines=50 --follow
        ;;
    _run)
        run_ap
        ;;
    *)
        printf 'Usage: %s {start|stop|status|logs}\n' "$0" >&2
        exit 2
        ;;
esac
