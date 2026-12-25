"""Repeat the defensive suite on independent G03 state, then restore the demo.

Requires a working final lab, a non-shallow checkout and the prebuilt class image.
The two sessions use the same project bridges at different times. Volumes persist.
"""
from pathlib import Path
from datetime import datetime, timezone
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
from tools.lab import IMAGE, REBUILD

LOG = ROOT/'evidence/sanitized_logs'
CAPTURE = ROOT/'evidence/pcaps/M3_tunnel_wan.pcap'
INDEX = LOG/'results.json'
CLIENT = 'scp-g03-m1-client-br-1'
LAB = ['python3','tools/lab.py']
run_id = secrets.token_hex(6)
fresh = dict(os.environ, SCP_REBUILD_ID=run_id)


def note(line):
    print(line, flush=True)
    with (LOG/'rebuild_review.txt').open('a') as f:
        f.write(line+'\n')


def require(cond, message):
    if not cond:
        raise RuntimeError(message)
    note('OK '+message)


def command(*args, env=None, expected=(0,)):
    note('$ '+shlex.join(args))
    result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=420)
    out = (result.stdout+result.stderr).strip().replace(str(ROOT),'.')
    note(out)
    require(result.returncode in expected, 'exit '+str(result.returncode))
    return out


def run_suite(env=None):
    command('bash','tests/run_all.sh','--maintenance',env=env, expected=(0,2))
    rows = json.loads(INDEX.read_text())
    require(len(rows)==15 and all(row['status']!='FAIL' for row in rows),'15 indexed results, no failed checks')
    command('python3','tests/runtime_review.py',env=env)
    return rows


def fingerprint():
    return command('docker','exec',CLIENT,'openssl','x509','-in','/run/identity/root.crt',
                   '-noout','-fingerprint','-sha256')


def main():
    if REBUILD or not (ROOT/'.git').exists():
        raise SystemExit('Run in original Git checkout with the default demo started.')
    (LOG/'rebuild_review.txt').write_text('')
    note(datetime.now(timezone.utc).isoformat()+'  G03 automated rebuild  '+run_id)
    note('Entry point: python3 tests/rebuild.py. All check-state operations use SCP_REBUILD_ID='+run_id)
    require(command('git','rev-parse','--is-shallow-repository')=='false','non-shallow checkout')
    command('git','rev-list','--all','--reflog','--count')
    command('docker','image','inspect','--format','{{.Id}}',IMAGE)
    command('python3','tests/runtime_review.py')
    first_root = fingerprint()
    before = run_suite()
    ref = LOG/'reference'
    ref.mkdir(exist_ok=True)
    for path in [INDEX, CAPTURE, LOG/'runtime_review.json', *[ROOT/r['evidence'] for r in before]]:
        shutil.copyfile(path,ref/path.name)
    scan = command('python3','tools/scan_secrets.py','--check-only')
    require('PASS' in scan and ' 0 historical' not in scan,'pre-rebuild Git scan')
    require(not command('docker','volume','ls','-q','--filter','name=scp03-check-'+run_id),
            'no previous volumes in clean namespace')
    command(*LAB,'down')
    try:
        for kind in ('container','network'):
            require(not command('docker',kind,'ls','-q','--filter','label=com.docker.compose.project=scp-g03-m1'),
                    'no active project '+kind)
        command(*LAB,'init',env=fresh)
        command(*LAB,'up',env=fresh)
        command('python3','tests/runtime_review.py',env=fresh)
        require(fingerprint()!=first_root,'different public root fingerprint')
        after = run_suite(fresh)
        require([(r['id'],r['status']) for r in before]==[(r['id'],r['status']) for r in after],
                'same results for every matrix row and the separate M4 operation')
        require((ref/'M3_tunnel_wan.pcap').read_bytes()!=CAPTURE.read_bytes(),'independent WAN recording')
    finally:
        try:
            command(*LAB,'down',env=fresh)
        finally:
            command(*LAB,'up')
            command('python3','tests/runtime_review.py',env=dict(os.environ,SCP_DEMO='1'))
            require(fingerprint()==first_root,'original demo root restored')
    note('PASS for reproducibility of the implemented checks. Missing scenarios remain unverified.')
    note(datetime.now(timezone.utc).isoformat())
    row = next(r for r in after if r['id']=='T13')
    row['actual'] = 'Git scan clean. A fresh PKI and six rebuilt nodes reproduced all recorded statuses. See rebuild_review.txt.'
    with (ROOT/row['evidence']).open('a') as f:
        f.write('python3 tests/rebuild.py\n'+row['actual']+'\n')
    INDEX.write_text(json.dumps(after,indent=2)+'\n')
    if any(r['status']!='PASS' for r in after):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
