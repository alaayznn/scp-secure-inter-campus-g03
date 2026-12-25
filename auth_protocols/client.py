import argparse
import socket
from pathlib import Path
from auth_protocols.common import (STAFF, SERVICE, require, nonce, receive, fresh, unseal, seal,
                                   derive, now, send, session)


def login(directory, name, secret, kdc=('10.3.1.20', 8800), web=('10.3.1.10', 8801)):
    require(name in STAFF)
    kc = derive(secret, (directory/(name+'.salt')).read_bytes())
    with socket.create_connection(kdc, 5) as sock, sock.makefile('rwb') as s:
        r1, n1 = nonce(), nonce()
        send(s, [name, r1, seal(kc, ['AS', name, 'KDC', r1], [now(), n1])])
        tgt, response = receive(s)
        echo, fields = unseal(kc, ['AS-REP', 'KDC', name, r1], response)
        require(echo == n1)
        kct = session(fields, name, 'TGS')
        r2, n2 = nonce(), nonce()
        send(s, [r2, tgt, seal(kct, ['TGS', name, SERVICE, r2, fields[2]], [now(), n2])])
        st, response = receive(s)
        echo, grant = unseal(kct, ['TGS-REP', SERVICE, name, r2], response)
        require(echo == n2 and grant[4] <= fields[4])
        kcs = session(grant, name, SERVICE)
    with socket.create_connection(web, 5) as sock, sock.makefile('rwb') as s:
        r3, n3 = nonce(), nonce()
        context = [name, SERVICE, r3, grant[2]]
        send(s, [name, r3, st, seal(kcs, ['AP', *context], [now(), n3])])
        echo, ns, stamp = unseal(kcs, ['AP-REP', *context], receive(s))
        fresh(stamp)
        require(echo == n3)
        send(s, seal(kcs, ['FINISH', *context], ns))
        require(unseal(kcs, ['ACCESS', *context], receive(s)) == ['Welcome', name, ns])
        return 'Welcome '+name


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('name', choices=STAFF, default='staff01', nargs='?')
    parser.add_argument('--negative', action='store_true', help='test rejection of a synthetic invalid credential')
    args = parser.parse_args()
    d = Path('/run/identity')
    try:
        print(login(d, args.name, b'invalid' if args.negative else (d/(args.name+'.login')).read_bytes()))
    except Exception:
        raise SystemExit('Access denied')
