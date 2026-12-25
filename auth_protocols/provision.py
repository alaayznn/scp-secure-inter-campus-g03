import os
import secrets
import sys
from pathlib import Path
from auth_protocols.common import STAFF, derive


def provision(root):
    for role in ('kdc', 'web-hq', 'client-br'):
        (root/role).mkdir(exist_ok=True, parents=True)
    def put(role, name, value):
        with (root/role/name).open('xb') as f:
            f.write(value)
    put('kdc', 'tgt.key', secrets.token_bytes(32))
    service = secrets.token_bytes(32)
    for role in ('web-hq', 'kdc'):
        put(role, 'service.key', service)
    for name in STAFF:
        secret, salt = secrets.token_hex(24).encode(), secrets.token_bytes(16)
        put('client-br', name+'.login', secret)
        put('client-br', name+'.salt', salt)
        put('kdc', name+'.user', derive(secret, salt))


if __name__ == '__main__':
    os.umask(0o077)
    provision(Path(sys.argv[1]))
