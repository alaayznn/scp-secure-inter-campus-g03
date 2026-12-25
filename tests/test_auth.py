import tempfile
import threading
import unittest
from unittest.mock import patch
import subprocess
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from cryptography.exceptions import InvalidTag
from auth_protocols import common as c, client, kdc, service, provision


class Authentication(unittest.TestCase):
    def test_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            provision.provision(base)
            with c.Server(('127.0.0.1', 0), base/'kdc', kdc.exchange) as a, \
                 c.Server(('127.0.0.1', 0), base/'web-hq', service.exchange) as b:
                for srv in (a, b):
                    threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    d = base/'client-br'
                    for name in c.STAFF:
                        args = [a.server_address, b.server_address]
                        secret = (d/(name+'.login')).read_bytes()
                        self.assertEqual(client.login(d, name, secret, *args), 'Welcome '+name)
                        self.assertRaisesRegex(ValueError, '^Access denied$', client.login, d, name, b'wrong', *args)
                finally:
                    a.shutdown()
                    b.shutdown()

    def test_cache_atomic_and_durable(self):
        with tempfile.TemporaryDirectory() as tmp:
            def reserve(i):
                try:
                    c.consume(Path(tmp)/'cache.db', ['AP', 'test-id'], c.now()+10)
                    return True
                except ValueError:
                    return False
            with ThreadPoolExecutor(4) as pool:
                self.assertEqual(sum(pool.map(reserve, range(5))), 1)
            self.assertFalse(reserve(6))

    def test_expiry_and_binding(self):
        self.assertRaises(ValueError, c.fresh, c.now()-61)
        self.assertRaises(ValueError, c.fresh, c.now()+65)
        t = c.mint('staff01', c.SERVICE, 300, c.now()+100)
        self.assertRaises(ValueError, c.session, t, 'staff02', c.SERVICE)
        self.assertRaises(ValueError, c.session, t, 'staff01', 'TGS')
        t[4] = c.now()-1
        self.assertRaises(ValueError, c.session, t, 'staff01', c.SERVICE)
        msg = c.seal(bytes(32), ['AS'], ['abc'])
        self.assertRaises(InvalidTag, c.unseal, bytes(32), ['TGS'], msg)
        self.assertRaises(InvalidTag, c.unseal, bytes([1])*32, ['AS'], msg)

    def test_clock_edges_and_ticket_expiry(self):
        with patch.object(c, 'now', return_value=1000):
            for timestamp in (940, 1000, 1060):
                c.fresh(timestamp)
            for timestamp in (939, 1061, True, 1000.0):
                self.assertRaises(ValueError, c.fresh, timestamp)
            ticket = c.mint('staff01', c.SERVICE, 300, 1020)
            self.assertEqual(ticket[4], 1020)
        with patch.object(c, 'now', return_value=1020):
            self.assertRaises(ValueError, c.session, ticket, 'staff01', c.SERVICE)

    def test_cache_survives_reopening_in_separate_process(self):
        # Only synthetic database labels. No authenticators, sockets or credentials.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'unit.db'
            c.consume(path, ['unit', 'row'], c.now()+90)
            snippet = (
                "from auth_protocols import common as c\nimport sys\n"
                "try:\n    c.consume(sys.argv[1], ['unit','row'], c.now()+90)\n"
                "except ValueError as exc:\n    print(str(exc))\n"
                "else:\n    sys.exit(1)\n"
            )
            result = subprocess.run([sys.executable,'-c',snippet,str(path)], check=True,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.stdout.splitlines(), ['Duplicate refused', 'Access denied'])
            print('Reopened cache in another process. Duplicate refused and logged.')

    def test_cache_expiry_is_inclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'unit.db'
            with patch.object(c, 'now', return_value=1000):
                c.consume(path, ['unit', 1], 1010)
                c.consume(path, ['other', 1], 1020)
            with patch.object(c, 'now', return_value=1010):
                self.assertRaises(ValueError, c.consume, path, ['unit', 1], 1030)
            with patch.object(c, 'now', return_value=1011):
                c.consume(path, ['unit', 1], 1030)
                self.assertRaises(ValueError, c.consume, path, ['other', 1], 1030)
