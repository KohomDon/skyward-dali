#!/system/bin/sh
# dali (MT6991) OTG watcher: USB drives need the MTU3 controller switched
# into host mode, which takes two things the recovery does not do on its
# own:
#   1. an offload provider registered with the controller driver
#      (/skyward/twrp_usb_otg_offload.ko, the module the 0.3.1
#      fork carried; ours was not built right and would not load);
#   2. the Type-C port turned source, which only takes while the gadget
#      is unbound and the charger's cc path is toggled.
# The watcher swaps the port between the PC gadget (MTP/adb) and host
# mode as a drive is attached or a cable plugged in.

set +e  # the sysfs paths come and go as the port changes; races must not
        # kill the watcher

tc=/sys/class/typec/port0
role=/sys/class/usb_role/16701000.usb0-role-switch/role
cc=/sys/class/power_supply/battery/cc_toggle
udc=/config/usb_gadget/g1/UDC
ko=/skyward/twrp_usb_otg_offload.ko

say() { echo "skyward-otg: $*" > /dev/kmsg; }
host() { grep -q '\[source\]' "$tc/power_role" 2>/dev/null && grep -q '\[host\]' "$tc/data_role" 2>/dev/null; }
partner() { [ -e "$tc-partner" ] 2>/dev/null; }
detached() { ! partner && [ "$(cat "$role" 2>/dev/null)" = none ]; }
config() { getprop sys.usb.config 2>/dev/null; }
bound() { cat "$udc" 2>/dev/null; }

provider() {
    grep -q twrp_usb_otg_offload /proc/modules 2>/dev/null && return 0
    insmod "$ko" && say "provider registered" || say "provider did not load: $?"
}

# Remember what the gadget was bound to, to put it back afterwards.
last_bound=

to_gadget() {
    say "back to the gadget"
    host || echo 0 > "$cc" 2>/dev/null
    if [ -n "$last_bound" ] && [ -z "$(bound)" ]; then
        echo "$last_bound" > "$udc" 2>/dev/null
    fi
}

to_host() {
    say "trying host mode"
    last_bound=$(bound)
    if [ -n "$last_bound" ]; then
        echo none > "$udc" 2>/dev/null
        sleep 1
    fi
    echo 0 > "$cc" 2>/dev/null
    sleep 1
    echo 1 > "$cc" 2>/dev/null
    echo dual > "$tc/port_type" 2>/dev/null
    i=0
    while [ $i -lt 20 ]; do
        if host; then say "host mode on"; return 0; fi
        sleep 1
        i=$((i + 1))
    done
    say "host mode did not take"
    return 1
}

say "watcher started"
while :; do
    provider
    if host; then
        # Wait out the drive: once it is pulled, hand the port back.
        while host; do sleep 2; done
        to_gadget
        continue
    fi
    if partner || [ "$(cat "$role" 2>/dev/null)" = device ]; then
        # A PC is talking to us; put the gadget back if we took it off.
        if [ -n "$last_bound" ] && [ -z "$(bound)" ]; then
            echo "$last_bound" > "$udc" 2>/dev/null
        fi
        sleep 3
        continue
    fi
    if detached; then
        case "$(config)" in
            adb | mtp | mtp,adb)
                if to_host && ! host; then
                    to_gadget
                fi
                ;;
        esac
    fi
    sleep 3
done
