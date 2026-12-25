"""Overlay for the group 03 final lab. The original baseline files stay intact."""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/'lab/docker-compose.yml'
IMAGE = 'scp-g03-lab:ubuntu24.04-m1'
ROLES = ['gw-hq','gw-branch','web-hq','kdc','client-br']
REBUILD = os.environ.get('SCP_REBUILD_ID', '')
if REBUILD and not re.fullmatch('[0-9a-f]{12}', REBUILD):
    raise ValueError('Invalid clean build identifier')
PREFIX = 'scp03-check-'+REBUILD+'-' if REBUILD else 'scp03-final-'
COMPOSE = ['docker','compose','--env-file','lab/.env.example','-f',str(BASE),'-f','tmp/final.yml']


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def overlay():
    data = json.loads(BASE.read_text())
    lines = ['services:']
    for name in data['services']:
        lines.extend([f'  {name}:', '    entrypoint: ["bash", "/work/tools/start_role.sh"]',
                      '    environment:', '      LAB_MODE: final',
                      '    healthcheck:', '      test: ["CMD", "test", "-f", "/run/ready"]',
                      '    volumes: !override'])
        if name.startswith('gw-') or name == 'web-hq':
            lines.insert(-1, '    cap_add: [NET_BIND_SERVICE]')
        if name == 'gw-branch':
            lines.insert(-1, '    depends_on: {gw-hq: {condition: service_healthy}}')
        for rel in ['ipsec','tools','tls','auth_protocols','crypto','tests','lab/roles']:
            lines.append(f'      - ../{rel}:/work/{rel}:ro')
        if name in ROLES:
            mode = 'rw' if name in ('kdc','web-hq') else 'ro'
            lines.append(f'      - {name}:/run/identity:{mode}')
    lines.append('volumes:')
    for name in ROLES:
        lines.extend([f'  {name}:',f'    name: {PREFIX}{name}', '    external: true'])
    (ROOT/'tmp').mkdir(exist_ok=True)
    (ROOT/'tmp/final.yml').write_text('\n'.join(lines)+'\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['config','build','init','refresh','up','rotate','revoke-gateway','replace-gateway','down','ps'])
    action = p.parse_args().action
    overlay()
    if action == 'build':
        run('docker','build','-t',IMAGE,'lab/docker')
    elif action in ('init','refresh','rotate','revoke-gateway','replace-gateway'):
        mounts = []
        for volume in ('signing','unlock','published'):
            mounts.extend(['-v',f'{PREFIX}{volume}:/{volume}'])
        for folder in ['tools','auth_protocols','pki']:
            mounts.extend(['-v',f'{ROOT/folder}:/work/{folder}:ro'])
        for role in ROLES:
            mounts.extend(['-v',f'{PREFIX}{role}:/roles/{role}'])
        command = {'init':'bash pki/build_pki.sh','refresh':'python3 pki/manage.py refresh',
                   'rotate':'python3 pki/manage.py rotate','revoke-gateway':'bash pki/revoke.sh gw-branch',
                   'replace-gateway':'python3 pki/manage.py replace-gateway'}[action]
        run('docker','run','--rm','--network','none','--entrypoint','bash', *mounts,
            '-e','SCP_UNLOCK=/unlock','-e','SCP_CA=/signing','-e','SCP_PUBLIC=/published',IMAGE,
            '-ec',command+' && python3 -m tools.prepare_roles')
        if action == 'rotate':
            for kind in ['root','issuing']:
                run(*COMPOSE,'exec','-T','web-hq','install','-m','644','/run/identity/'+kind+'.der','/run/site/public/crl/'+kind+'.crl')
            run(*COMPOSE,'exec','-T','web-hq','nginx','-p','/run/site/','-c','portal.conf','-t')
            run(*COMPOSE,'exec','-T','web-hq','nginx','-p','/run/site/','-c','portal.conf','-s','reload')
        elif action != 'init':
            run(*COMPOSE,'restart','-t','2','web-hq','gw-hq','gw-branch')
    elif action == 'up':
        run(*COMPOSE,'up','-d','--no-build')
        record = ROOT/'evidence/sanitized_logs/M1_host_l2_rules.json'
        previous = record.read_bytes() if record.exists() else None
        try:
            run(sys.executable,'lab/host_l2_transit.py','--apply')
            record.with_name('M3_host_l2_rules.json').write_bytes(record.read_bytes())
        finally:
            if previous:
                record.write_bytes(previous)
    elif action == 'down':
        run(sys.executable, 'lab/host_l2_transit.py','--remove')
        run(*COMPOSE,'down')
    else:
        run(*COMPOSE,action)


if __name__ == '__main__':
    main()
