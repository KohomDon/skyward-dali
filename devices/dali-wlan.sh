#!/system/bin/sh
set -eu

# Every failure is said on the kernel log, so a WLAN that does not come up
# says which step refused, where the recovery's log shows only the exit.
say() { echo "dali-wlan: $*" > /dev/kmsg 2>/dev/null || true; }

nvdata=/mnt/vendor/nvdata
owned=/skyward/run/wlan-nvdata-mounted
control=/dev/wmtWifi
wait_prop() {
    local attempt=0
    while [ "$(getprop "$1")" != "$2" ]; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 100 ]; then say "timed out waiting for $1=$2"; echo "timed out waiting for $1=$2" >&2; return 1; fi
        sleep 0.1
    done
}

case "$1" in
on)
    if [ "$(getprop vendor.connsys.driver.ready)" != yes ]; then
        LD_LIBRARY_PATH=/system/lib64:/vendor/lib64 /vendor/bin/conninfra_loader || { say "conninfra_loader failed"; exit 1; }
        wait_prop vendor.connsys.driver.ready yes || exit 1
    fi
    [ -e "$control" ] || { say "$control is not there; the wmt chrdev driver did not start"; exit 1; }
    chown wifi:wifi "$control" || { say "chown $control failed"; exit 1; }
    chmod 0660 "$control" || { say "chmod $control failed"; exit 1; }
    chown bluetooth:bluetooth /dev/ttyS3 || { say "chown /dev/ttyS3 failed"; exit 1; }
    if [ -e /proc/stpbt/bt_uart_launcher_notify ]; then
        chown bluetooth:bluetooth /proc/stpbt/bt_uart_launcher_notify || { say "chown /proc/stpbt/bt_uart_launcher_notify failed"; exit 1; }
    else
        say "/proc/stpbt/bt_uart_launcher_notify is not there; the bluetooth uart driver is not loaded"
    fi
    if ! grep -q " $nvdata " /proc/mounts; then
        mkdir -p "$nvdata" || { say "mkdir $nvdata failed"; exit 1; }
        mount -t ext4 -o ro,noload /dev/block/by-name/nvdata "$nvdata" || { say "mount nvdata failed"; exit 1; }
        touch "$owned" || { say "touch $owned failed"; exit 1; }
    fi
    # This firmware's manufacturing record is 11264 bytes plus a two-byte trailer.
    size=$(stat -c %s "$nvdata/APCFG/APRDEB/WIFI" 2>/dev/null) || { say "cannot stat $nvdata/APCFG/APRDEB/WIFI"; exit 1; }
    [ "$size" = 11266 ] || { say "WIFI record is $size bytes, expected 11266"; exit 1; }
    test -s "$nvdata/APCFG/APRDEB/CONNXO" || { say "$nvdata/APCFG/APRDEB/CONNXO is missing or empty"; exit 1; }
    setprop vendor.service.wifi_nvram Ready:1,11264
    setprop vendor.service.connxo_nvram.file "$nvdata/APCFG/APRDEB/CONNXO"
    setprop ctl.start skyward-wifi-uart
    if [ "$(getprop init.svc.skyward-wifi-cal)" != running ]; then
        setprop vendor.mtk.nvram.ready 0
        setprop ctl.start skyward-wifi-cal
    fi
    wait_prop vendor.mtk.nvram.ready 1 || exit 1
    # wlan0 survives radio power-off, so request power on every enable.
    printf '1\n' > "$control" || { say "writing 1 to $control failed"; exit 1; }
    ;;
off)
    status=0
    if [ -d /sys/class/net/wlan0 ]; then printf '0\n' > "$control" || status=1; fi
    for service in skyward-wifi-cal skyward-wifi-uart; do
        if [ "$(getprop "init.svc.$service")" = running ]; then
            setprop ctl.stop "$service" && wait_prop "init.svc.$service" stopped || status=1
        fi
    done
    if [ -f "$owned" ]; then umount "$nvdata" && rm "$owned" || status=1; fi
    exit "$status"
    ;;
*) exit 2 ;;
esac
