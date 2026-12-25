from auth_protocols.common import (STAFF, SERVICE, SKEW, require, receive, fresh, unseal, seal,
                                   consume, mint, now, send, session, serve)


def exchange(directory, src, dst):
    name, r1, proof = receive(src)
    require(name in STAFF and len(r1) == 32)
    kc = (directory/(name+'.user')).read_bytes()
    stamp, challenge = unseal(kc, ['AS', name, 'KDC', r1], proof)
    fresh(stamp)
    consume(directory/'cache.db', ['AS', name, r1], stamp+SKEW)
    tgt = mint(name, 'TGS', 600, now()+600)
    kt = (directory/'tgt.key').read_bytes()
    wrapped = seal(kt, ['TGT', 'AS', 'TGS'], tgt)
    send(dst, [wrapped, seal(kc, ['AS-REP', 'KDC', name, r1], [challenge, tgt])])
    r2, blob, auth = receive(src)
    require(len(r2) == 32)
    ticket = unseal(kt, ['TGT', 'AS', 'TGS'], blob)
    kct = session(ticket, name, 'TGS')
    stamp, n2 = unseal(kct, ['TGS', name, SERVICE, r2, ticket[2]], auth)
    fresh(stamp)
    consume(directory/'cache.db', ['TGS', ticket[2], r2], ticket[4]+SKEW)
    st = mint(name, SERVICE, 300, ticket[4])
    ks = (directory/'service.key').read_bytes()
    send(dst, [seal(ks, ['ST', 'TGS', SERVICE], st),
               seal(kct, ['TGS-REP', SERVICE, name, r2], [n2, st])])
    print('AS and TGS accepted', name, flush=True)


if __name__ == '__main__':
    serve('10.3.1.20', 8800, exchange)
