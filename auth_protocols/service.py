from auth_protocols.common import (SERVICE, SKEW, require, nonce, receive, fresh, unseal, seal,
                                   consume, now, send, session, serve)


def exchange(directory, src, dst):
    name, r3, blob, proof = receive(src)
    require(len(r3) == 32)
    st = unseal((directory/'service.key').read_bytes(), ['ST', 'TGS', SERVICE], blob)
    kcs = session(st, name, SERVICE)
    context = [name, SERVICE, r3, st[2]]
    stamp, n3 = unseal(kcs, ['AP', *context], proof)
    fresh(stamp)
    consume(directory/'cache.db', ['AP', *context], st[4]+SKEW)
    ns = nonce()
    send(dst, seal(kcs, ['AP-REP', *context], [n3, ns, now()]))
    require(unseal(kcs, ['FINISH', *context], receive(src)) == ns and now() < st[4])
    send(dst, seal(kcs, ['ACCESS', *context], ['Welcome', name, ns]))
    print('Mutual authentication accepted', name, flush=True)


if __name__ == '__main__':
    serve('10.3.1.10', 8801, exchange)
