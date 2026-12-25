"""Wire format, keys and shared acceptance rules for the G03 lab."""
import json
import os
import secrets
import socketserver
import sqlite3
import struct
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

STAFF = ('staff01', 'staff02', 'staff03')
SERVICE = 'portal.g03.scp.lab'
SKEW = 60
DENIED = {'error': 'Access denied'}


def require(condition):
    if not condition:
        raise ValueError('Access denied')


def now():
    return int(time.time())


def nonce():
    return secrets.token_hex(16)


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()


def fresh(stamp):
    require(type(stamp) is int and abs(now()-stamp) <= SKEW)


def derive(secret, salt):
    return Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(secret)


def hkdf(key, salt, context):
    return HKDF(hashes.SHA256(), 32, salt, encode(['G03', 1, context])).derive(key)


def seal(key, label, body):
    salt, iv = secrets.token_bytes(32), secrets.token_bytes(12)
    cipher = AESGCM(hkdf(key, salt, label))
    return (salt + iv + cipher.encrypt(iv, encode(body), encode([1, label]))).hex()


def unseal(key, label, blob):
    raw = bytes.fromhex(blob)
    require(len(raw) >= 60 and raw.hex() == blob)
    cipher = AESGCM(hkdf(key, raw[:32], label))
    return json.loads(cipher.decrypt(raw[32:44], raw[44:], encode([1, label])))


def mint(name, target, seconds, limit):
    stamp = now()
    return [name, target, nonce(), stamp, min(stamp+seconds, limit), secrets.token_hex(32)]


def session(ticket, name, target):
    owner, dest, ident, start, end, seed = ticket
    require(owner == name and name in STAFF and dest == target)
    require(start <= now()+SKEW and now() < end and 0 < end-start <= (600 if target=='TGS' else 300))
    return hkdf(bytes.fromhex(seed), bytes.fromhex(ident), [owner, dest, start, end])


def consume(path, label, until):
    with closing(sqlite3.connect(path, timeout=2)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS seen (id BLOB PRIMARY KEY, expiry INTEGER)')
        db.execute('BEGIN IMMEDIATE')
        db.execute('DELETE FROM seen WHERE expiry < ?', (now(),))
        require(db.execute('SELECT count(*) FROM seen').fetchone()[0] < 10000)
        try:
            db.execute('INSERT INTO seen VALUES(?,?)', (encode(label), until))
        except sqlite3.IntegrityError:
            print('Duplicate refused', flush=True)
            raise ValueError('Access denied') from None


def send(stream, value):
    data = encode(value)
    require(0 < len(data) <= 65536)
    stream.write(struct.pack('!I', len(data))+data)
    stream.flush()


def receive(stream):
    n, = struct.unpack('!I', stream.read(4))
    require(0 < n <= 65536)
    buf = stream.read(n)
    value = json.loads(buf)
    require(encode(value) == buf and value != DENIED)
    return value


class Server(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, addr, directory, operation):
        self.directory = Path(directory)
        self.operation = operation
        super().__init__(addr, Handler)


class Handler(socketserver.StreamRequestHandler):
    timeout = 4

    def handle(self):
        try:
            self.server.operation(self.server.directory, self.rfile, self.wfile)
        except Exception:
            print('Access denied', flush=True)
            time.sleep(.15)
            try:
                send(self.wfile, DENIED)
            except OSError:
                pass


def serve(address, port, operation):
    os.umask(0o077)
    with Server((address, port), '/run/identity', operation) as s:
        s.serve_forever()
