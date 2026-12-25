#!/usr/bin/env bash
set -euo pipefail
[[ $GROUP_ID == 03 && $LAB_MODE == final && $ROLE == "$1" ]]
case "$1" in
  gw-hq) site=1; remote=2; here=172.16.3.10; peer=172.16.3.20 ;;
  gw-branch) site=2; remote=1; here=172.16.3.20; peer=172.16.3.10 ;;
  *) exit 2 ;;
esac
iface() { ip -o -4 addr show | awk -v ip="$1/24" '$4==ip { print $2 }'; }
wan=$(iface "$here")
lan=$(iface "10.3.$site.1")
[[ -n $wan && -n $lan && $lan != "$wan" ]]
src=10.3.$site.0/24
dst=10.3.$remote.0/24
iptables -P FORWARD DROP
iptables -P INPUT DROP
iptables -P OUTPUT DROP
iptables -F
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
for proto in udp esp; do
    opts=(-p "$proto")
    if [[ $proto == udp ]]; then opts+=(-m multiport --dports 500,4500); fi
    iptables -A INPUT -i "$wan" -s "$peer" -d "$here" "${opts[@]}" -j ACCEPT
    iptables -A OUTPUT -o "$wan" -s "$here" -d "$peer" "${opts[@]}" -j ACCEPT
done
# No unconditional established-flow exception. Every forwarded packet needs XFRM.
iptables -A FORWARD -i "$lan" -o "$wan" -s "$src" -d "$dst" -m policy --dir out --pol ipsec --proto esp --mode tunnel --tunnel-src "$here" --tunnel-dst "$peer" -j ACCEPT
iptables -A FORWARD -i "$wan" -o "$lan" -s "$dst" -d "$src" -m policy --dir in --pol ipsec --proto esp --mode tunnel --tunnel-src "$peer" --tunnel-dst "$here" -j ACCEPT
ip route replace "$dst" via "$peer"
