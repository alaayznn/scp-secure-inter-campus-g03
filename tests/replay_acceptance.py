"""Replay one captured AP frame against weak and hardened loopback fixtures.

Both endpoints run only on 127.0.0.1 in the client test process. The weak
endpoint deliberately omits the production replay reservation and is never
started as part of the lab services.
"""
import json
import socket
import struct
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from auth_protocols import common as c, provision, service


def weak_exchange(directory, src, dst):
    name, r3, blob, proof = c.receive(src)
    st = c.unseal((directory/'service.key').read_bytes(), ['ST', 'TGS', c.SERVICE], blob)
    kcs = c.session(st, name, c.SERVICE)
    context = [name, c.SERVICE, r3, st[2]]
    stamp, n3 = c.unseal(kcs, ['AP', *context], proof)
    c.fresh(stamp)
    # Intentionally weak fixture: the service never reserves this AP context.
    ns = c.nonce()
    c.send(dst, c.seal(kcs, ['AP-REP', *context], [n3, ns, c.now()]))
    c.require(c.unseal(kcs, ['FINISH', *context], c.receive(src)) == ns)
    c.send(dst, c.seal(kcs, ['ACCESS', *context], ['Welcome', name, ns]))


def frame(value):
    data = c.encode(value)
    return struct.pack('!I', len(data)) + data


def read_frame(stream, allow_denied=False):
    length = struct.unpack('!I', stream.read(4))[0]
    value = json.loads(stream.read(length))
    if not allow_denied:
        c.require(value != c.DENIED)
    return value


def captured_request(directory):
    name = 'staff01'
    ticket = c.mint(name, c.SERVICE, 300, c.now()+300)
    st = c.seal((directory/'service.key').read_bytes(), ['ST', 'TGS', c.SERVICE], ticket)
    kcs = c.session(ticket, name, c.SERVICE)
    r3 = c.nonce()
    context = [name, c.SERVICE, r3, ticket[2]]
    proof = c.seal(kcs, ['AP', *context], [c.now(), c.nonce()])
    return frame([name, r3, st, proof]), kcs, context


def exchange_once(address, captured, kcs, context, expected):
    with socket.create_connection(address, 3) as sock, sock.makefile('rwb') as stream:
        sock.sendall(captured)
        reply = read_frame(stream, allow_denied=True)
        if expected == 'denied':
            c.require(reply == c.DENIED)
            return 'denied'
        ap_reply = c.unseal(kcs, ['AP-REP', *context], reply)
        n3, ns, stamp = ap_reply
        c.fresh(stamp)
        c.send(stream, c.seal(kcs, ['FINISH', *context], ns))
        access = c.unseal(kcs, ['ACCESS', *context], read_frame(stream))
        c.require(access == ['Welcome', 'staff01', ns])
        return 'accepted'


def main(mode):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        provision.provision(root)
        captured, kcs, context = captured_request(root/'web-hq')
        digest = __import__('hashlib').sha256(captured).hexdigest()
        observed = {}
        modes = ('weak', 'hardened') if mode == 'matrix' else (mode,)
        for endpoint in modes:
            operation = weak_exchange if endpoint == 'weak' else service.exchange
            with c.Server(('127.0.0.1', 0), root/'web-hq', operation) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    first = exchange_once(server.server_address, captured, kcs, context, 'accepted')
                    second = exchange_once(server.server_address, captured, kcs, context,
                                           'accepted' if endpoint == 'weak' else 'denied')
                    observed[endpoint] = (first, second)
                    c.require(first == 'accepted')
                    c.require(second == ('accepted' if endpoint == 'weak' else 'denied'))
                finally:
                    server.shutdown()
        for endpoint, (first, second) in observed.items():
            print(f'{endpoint}: same captured AP frame SHA256={digest}; first={first}; replay={second}')


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('weak', 'hardened', 'matrix'):
        raise SystemExit('usage: replay_acceptance.py weak|hardened|matrix')
    main(sys.argv[1])
