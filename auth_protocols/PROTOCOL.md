# G03 ticket protocol, version 1

This educational protocol uses the roles described in [RFC 4120](https://www.rfc-editor.org/rfc/rfc4120). It has its own wire format and is incompatible with Kerberos V5. C runs on client-br. AS and TGS share one socket on kdc at 10.3.1.20 TCP 8800. S is portal.g03.scp.lab on web-hq at 10.3.1.10 TCP 8801. Only that service is authorized.

## Provisioning and keys

An offline helper creates separate 32-byte TGT and service wrapping keys KT and KS. Only the KDC has KT. The KDC and web-hq have KS. Each staff client has a random 48-character lab secret and 16-byte salt. The KDC stores KC = scrypt(secret, salt, N=32768, r=8, p=1, length=32). The derived key is itself a credential. The client volume models three synthetic accounts on one test workstation. TLS certificate revocation and the KDC account lifecycle are independent.

Each frame starts with an unsigned big-endian 32-bit payload length from 1 to 65536. The payload is canonical UTF-8 JSON with compact separators and sorted keys. The receiver re-encodes and compares bytes. Times are integer UTC seconds. Each r, n and ticket ID is an independent 128-bit random value encoded in lowercase hex.

E(K,L,X) is hex(salt32 || iv12 || AES-256-GCM(k,iv12,JSON(X),JSON([1,L]))), including the full authentication tag. Each call generates a fresh random salt and IV. HKDF-SHA256 derives k from K, salt32 and JSON(["G03",1,L]). Thus even an IV collision across different salts uses different subkeys. This relies on the OS random generator. It does not require synchronizing an IV counter between machines.

Ticket fields F = [C,destination,id,issued,expires,seed32hex]. The KDC creates a new seed per ticket. Session(K) below means HKDF-SHA256 over that seed with raw ticket ID as salt and JSON(["G03",1,[C,destination,issued,expires]]) as info. KCT comes from FT, KCS from FS. Only the opaque TGT or ST goes back to its verifier. The client receives its own encrypted copy of the ticket fields.

## Wire sequence

~~~text
1  C → AS   [C,r1,E(KC,["AS",C,"KDC",r1],[t1,n1])]
2  AS → C   [TGT,E(KC,["AS-REP","KDC",C,r1],[n1,FT])]
             TGT = E(KT,["TGT","AS","TGS"],FT)
3  C → TGS  [r2,TGT,E(KCT,["TGS",C,S,r2,FT.id],[t2,n2])]
4  TGS → C  [ST,E(KCT,["TGS-REP",S,C,r2],[n2,FS])]
             ST = E(KS,["ST","TGS",S],FS)
             Q = [C,S,r3,FS.id]
5  C → S    [C,r3,ST,E(KCS,["AP",...Q],[t3,n3])]
6  S → C    E(KCS,["AP-REP",...Q],[n3,nS,tS])
7  C → S    E(KCS,["FINISH",...Q],nS)
8  S → C    E(KCS,["ACCESS",...Q],["Welcome",C,nS])
~~~

C checks the echoed nonce before trusting each response. AS and TGS check the authenticated identity, timestamp and request ID. S checks the service name, owner, lifetime, tag and context before reserving a cache entry. It issues a challenge on that same connection and grants access only after valid confirmation while the ticket is live. C requires the final authenticated result.

## Freshness and recovery

The skew window is ±60 seconds. TGT lifetime is 600 seconds. ST lifetime is at most 300 seconds and cannot exceed TGT expiry. AS stores (AS,C,r1) through t1+60. TGS stores (TGS,FT.id,r2) and S stores (AP,C,S,r3,FS.id) through ticket expiry plus skew. A SQLite immediate transaction purges expired rows, applies a 10,000-entry ceiling and inserts under a unique primary key. Duplicate inserts fail before access. The cache resides on the role volume. Restore cache and keys together or rotate keys before resuming service after state loss.

The servers handle one connection at a time with four-second socket timeouts. They send the same denial on invalid requests. This limits concurrency and does not eliminate timing or denial-of-service risk. A captured password-derived proof may allow offline guessing if an operator substitutes a weak secret. There is no PAKE, cross-realm trust, synchronized clock service or production account management. A freshness-free implementation could accept an old authenticated message as new. The local regression checks duplicate reservations, stale timestamps and context separation without a weak service.
