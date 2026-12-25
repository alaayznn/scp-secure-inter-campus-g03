"""Small binary-file CLI. Never print secret material or overwrite existing outputs."""
import argparse
import os
from pathlib import Path
from secrets import token_bytes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

Ed = ed25519.Ed25519PrivateKey
X = x25519.X25519PrivateKey


def authenticate(key, data, tag=None):
    if len(key) < 16:
        raise ValueError("MAC key too short")
    ctx = hmac.HMAC(key, hashes.SHA256())
    ctx.update(data)
    if tag is not None:
        ctx.verify(tag)
        return
    return ctx.finalize()


def agree(key, peer):
    private = X.from_private_bytes(key)
    shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
    parties = sorted([private.public_key().public_bytes_raw(), peer])
    return HKDF(hashes.SHA256(), 32, None, b"scp/g03/agreement/1" + b"".join(parties)).derive(shared)


def crypt(key, data, aad, decrypt=False):
    if len(key) != 32:
        raise ValueError("expected 32 bytes")
    if decrypt:
        if len(data) < 60:
            raise InvalidTag()
        salt, nonce = data[:32], data[32:44]
    else:
        salt, nonce = token_bytes(32), token_bytes(12)
    subkey = HKDF(hashes.SHA256(), 32, salt, b"scp/file/1").derive(key)
    cipher = AESGCM(subkey)
    if decrypt:
        return cipher.decrypt(nonce, data[44:], aad)
    return salt + nonce + cipher.encrypt(nonce, data, aad)


def write(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                           getattr(os, 'O_BINARY', 0), 0o600), 'wb') as f:
        f.write(data)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='op', required=True)
    gen = sub.add_parser('generate')
    gen.add_argument('kind', choices=['ed25519', 'x25519', 'aes', 'hmac'])
    gen.add_argument('key', type=Path)
    for op in ['sign', 'verify', 'mac', 'check-mac', 'encrypt', 'decrypt', 'ecdh']:
        parser = sub.add_parser(op)
        for arg in ('key', 'input', 'proof' if op in ('verify', 'check-mac') else 'output'):
            parser.add_argument(arg, type=Path)
        if op in ('encrypt', 'decrypt'):
            parser.add_argument('--aad', default='scp-message-v1')
    a = p.parse_args()
    if a.op == 'generate':
        if a.kind in ('aes', 'hmac'):
            return write(a.key, token_bytes(32))
        k = (Ed if a.kind == 'ed25519' else X).generate()
        write(a.key, k.private_bytes_raw())
        return write(str(a.key) + '.pub', k.public_key().public_bytes_raw())
    key, data = a.key.read_bytes(), a.input.read_bytes()
    if a.op == 'verify':
        ed25519.Ed25519PublicKey.from_public_bytes(key).verify(a.proof.read_bytes(), data)
    elif a.op == 'check-mac':
        authenticate(key, data, a.proof.read_bytes())
    elif a.op == 'sign':
        return write(a.output, Ed.from_private_bytes(key).sign(data))
    elif a.op == 'mac':
        return write(a.output, authenticate(key, data))
    elif a.op == 'ecdh':
        return write(a.output, agree(key, data))
    else:
        return write(a.output, crypt(key, data, a.aad.encode(), a.op == 'decrypt'))
    print('verified')


if __name__ == '__main__':
    try:
        main()
    except (InvalidSignature, InvalidTag, ValueError, OSError):
        raise SystemExit('Rejected input or unavailable file')
