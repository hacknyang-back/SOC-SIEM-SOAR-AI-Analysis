#!/bin/bash
# Real packets through the INPUT chain from a throwaway namespace: one lab-net source, one outside source.
set -u; LAB=192.168.111.250; OUT=10.99.0.2; T=192.168.111.155
cleanup(){ ip route del $LAB/32 dev vfw0 2>/dev/null; ip link del vfw0 2>/dev/null; ip netns del fwt 2>/dev/null; }
trap cleanup EXIT; cleanup
ip netns add fwt && ip link add vfw0 type veth peer name vfw1 netns fwt || exit 1
ip addr add 10.99.0.1/30 dev vfw0; ip link set vfw0 up; ip route add $LAB/32 dev vfw0
ip netns exec fwt sh -c "ip link set lo up; ip addr add $OUT/30 dev vfw1; ip addr add $LAB/32 dev vfw1; ip link set vfw1 up; ip route add default via 10.99.0.1"
probe(){ ip netns exec fwt python3 - "$1" "$2" "$3" <<'PY'
import socket, sys
src, port, proto = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3); s.bind((src, 0))
try:
    s.connect(("192.168.111.155", port))
    banner = ""
    if port == 22:
        banner = " banner=" + s.recv(20).decode(errors="replace").strip()[:12]
    print("open" + banner)
except socket.timeout: print("blocked(timeout)")
except OSError as e: print("refused" if e.errno == 111 else f"error({e.errno})")
PY
}
for p in 22 8443 1514 1515 514; do printf "%-5s lab(%s)=%-28s outside(%s)=%s\n" $p $LAB "$(probe $LAB $p tcp)" $OUT "$(probe $OUT $p tcp)"; done
