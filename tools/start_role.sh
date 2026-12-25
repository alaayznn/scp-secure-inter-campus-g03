#!/usr/bin/env bash
set -euo pipefail
[[ $GROUP_ID == 03 && $GROUP_NUM == 3 && $LAB_MODE == final ]]
cd /work
if [[ -e /run/ready ]]; then unlink /run/ready; fi
while ip route del default 2>/dev/null; do :; done
if [[ $ROLE == gw-* ]]; then
    # Docker restart keeps the writable layer but starts a new PID namespace.
    # An old pidfile can point to an unrelated process after PID reuse.
    if pgrep -x charon >/dev/null; then exit 1; fi
    if [[ -f /run/charon.pid ]]; then unlink /run/charon.pid; fi
    : > /run/charon.log
    bash ipsec/hardening/gw_firewall.sh "$ROLE"
    cd /etc/swanctl
    install -m 644 /work/ipsec/"$ROLE"/swanctl.conf swanctl.conf
    install -m 600 /run/identity/"$ROLE".key private/
    install -m 644 /run/identity/"$ROLE".crt x509/
    install -m 644 /run/identity/root.crt x509ca/
    install -m 644 /run/identity/issuing.crt x509/
    install -m 644 /run/identity/{root,issuing}.crl x509crl/
    cat >/etc/strongswan.d/scp-logs.conf <<'END'
charon {
    filelog {
        scplog {
            path = /run/charon.log
            default = 1
            flush_line = yes
        }
    }
}
END
    /usr/lib/ipsec/charon > /run/ike.log 2>&1 &
    pid=$!
    for i in {1..50}; do
        kill -0 "$pid"
        swanctl --stats >/dev/null 2>&1 && break
        sleep .2
    done
    swanctl --load-all --noprompt
    touch /run/ready
    wait "$pid" || true
    unlink /run/ready
    exec sleep infinity
fi
iptables -P FORWARD DROP
iptables -P INPUT DROP
iptables -P OUTPUT DROP
iptables -F
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -s 10.3.0.0/16 -j ACCEPT
iptables -A OUTPUT -d 10.3.0.0/16 -j ACCEPT
case "$ROLE" in
  client-br) ip route replace 10.3.1.0/24 via 10.3.2.1 mtu 1380 ;;
  web-hq|kdc) ip route replace 10.3.2.0/24 via 10.3.1.1 mtu 1380 ;;
  attacker) ip route replace 10.3.2.0/24 via 172.16.3.20 ;;
  *) exit 2 ;;
esac
if [[ $ROLE == web-hq ]]; then
    mkdir -p /run/site/{logs,public/crl}
    ln -sfn /run/identity /run/site/identity
    ln -sfn /work/tls/html /run/site/html
    install -m 644 /run/identity/*.der /run/site/public/crl/
    for n in root issuing; do cp /run/site/public/crl/$n.der /run/site/public/crl/$n.crl; done
    cp tls/nginx/portal.conf /run/site/portal.conf
    nginx -p /run/site/ -c portal.conf -t
    nginx -p /run/site/ -c portal.conf -g 'daemon off;' &
    python3 -m auth_protocols.service &
    touch /run/ready
    wait -n
    exit 1
fi
touch /run/ready
if [[ $ROLE == kdc ]]; then exec python3 -m auth_protocols.kdc; fi
exec sleep infinity
