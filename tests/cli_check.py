"""End-to-end CLI checks on disposable files outside the checkout."""
from pathlib import Path
import subprocess
import sys
import tempfile

TOOL = Path(__file__).resolve().parents[1]/'crypto/scpcrypt.py'


def run(*args, reject=False):
    code = subprocess.run([sys.executable, TOOL, *args], cwd=d, capture_output=True).returncode
    if (code != 0)!=reject:
        raise RuntimeError(args[0])
    print(' '.join(args), 'refused as expected' if reject else 'OK')


with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    (d/'message').write_bytes(bytes(range(256)))
    (d/'changed').write_bytes(b'x'+bytes(range(1,256)))
    for kind,key in [('ed25519','sig.key'),('hmac','mac.key'),('aes','aes.key'),('x25519','a.key'),('x25519','b.key')]:
        run('generate',kind,key)
    run('sign','sig.key','message','signature')
    run('verify','sig.key.pub','message','signature')
    run('verify','sig.key.pub','changed','signature',reject=True)
    run('mac','mac.key','message','tag')
    run('check-mac','mac.key','message','tag')
    run('check-mac','mac.key','changed','tag',reject=True)
    run('encrypt','aes.key','message','sealed','--aad','03')
    run('decrypt','aes.key','sealed','output','--aad','03')
    run('decrypt','aes.key','sealed','invalid','--aad','04',reject=True)
    run('ecdh','a.key','b.key.pub','ab.key')
    run('ecdh','b.key','a.key.pub','ba.key')
    if ((d/'ab.key').read_bytes()!=(d/'ba.key').read_bytes() or (d/'invalid').exists() or
            (d/'message').read_bytes()!=(d/'output').read_bytes()):
        raise RuntimeError('content mismatch')
    print('PASS: binary round trip, agreement and refusal without output.')
