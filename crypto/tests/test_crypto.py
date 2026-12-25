import unittest
from crypto.scpcrypt import Ed, X, authenticate, agree, crypt, InvalidTag, InvalidSignature


class CryptoTests(unittest.TestCase):
    def test_rfc4231_case1(self):
        k = b'\x0b' * 20
        t = authenticate(k, b'Hi There')
        self.assertEqual(t.hex(), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7')
        authenticate(k, b'Hi There', t)
        for data, tag in [(b'Hi There!', t), (b'Hi There', bytes(32))]:
            self.assertRaises(InvalidSignature, authenticate, k, data, tag)

    def test_rfc8032_section_7_1(self):
        k = Ed.from_private_bytes(bytes.fromhex(
            '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'))
        s = k.sign(b'')
        self.assertEqual(s.hex(), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                         '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        k.public_key().verify(s, b'')
        self.assertRaises(InvalidSignature, k.public_key().verify, s, b'x')
        self.assertRaises(InvalidSignature, k.public_key().verify, bytes(64), b'')

    def test_aead_all_bytes_and_context(self):
        k = bytes(range(32))
        blob = crypt(k, b'campus', b'03')
        self.assertEqual(crypt(k, blob, b'03', True), b'campus')
        self.assertNotEqual(blob, crypt(k, b'campus', b'03'))
        for i in range(len(blob)):
            changed = blob[:i] + bytes([blob[i] ^ 1]) + blob[i+1:]
            self.assertRaises(InvalidTag, crypt, k, changed, b'03', True)
        self.assertRaises(InvalidTag, crypt, k, blob, b'04', True)

    def test_x25519(self):
        a, b = X.generate(), X.generate()
        self.assertEqual(agree(a.private_bytes_raw(), b.public_key().public_bytes_raw()),
                         agree(b.private_bytes_raw(), a.public_key().public_bytes_raw()))
        self.assertRaises(ValueError, agree, a.private_bytes_raw(), bytes(32))
