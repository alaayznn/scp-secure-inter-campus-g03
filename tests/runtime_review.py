"""Read-only checks on the running six-node lab. Never read private key content."""
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import json
import os
import time
import sys

ROLES = ['gw-hq','gw-branch','web-hq','client-br','kdc','attacker']
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.lab import PREFIX
record = dict(utc=datetime.now(timezone.utc).isoformat(), command='python3 tests/runtime_review.py', roles={})


def docker(*args):
    return subprocess.check_output(['docker',*args], text=True, timeout=20).strip()


def require(value):
    if not value:
        raise RuntimeError('Unexpected state on '+role)


deadline = time.monotonic() + 60
for role in ROLES:
    container = 'scp-g03-m1-'+role+'-1'
    state = json.loads(docker('inspect',container))[0]
    while state['State']['Health']['Status']=='starting' and time.monotonic()<deadline:
        time.sleep(1)
        state = json.loads(docker('inspect',container))[0]
    require(state['State']['Health']['Status']=='healthy')
    require(not state['HostConfig']['Privileged'] and not state['HostConfig']['PortBindings'])
    require(state['Config']['Labels']['com.docker.compose.project']=='scp-g03-m1')
    mounts = [m['Name'] for m in state['Mounts'] if m['Type']=='volume']
    require(mounts==([] if role=='attacker' else [PREFIX+role]))
    require(all(not m['RW'] for m in state['Mounts'] if m['Type']=='bind'))
    require(not docker('exec',container,'ip','route','show','default'))
    forwarding = docker('exec',container,'cat','/proc/sys/net/ipv4/ip_forward')
    require(forwarding==('1' if role.startswith('gw-') else '0'))
    keys = []
    if role!='attacker':
        keys = docker('exec',container,'find','/run/identity','-type','f','-name','*.key','-printf','%m %f\\n').splitlines()
        require(keys and all(s.startswith('600 ') for s in keys))
    record['roles'][role]=dict(health='healthy',address={k:v['IPAddress'] for k,v in state['NetworkSettings']['Networks'].items()},
                               forwarding=forwarding,identity_volumes=mounts,private_modes=keys)
for suffix in ('wan','hq','branch'):
    network=json.loads(docker('network','inspect','scp-g03-m1_'+suffix))[0]
    require(network['Internal'] and network['Options']['com.docker.network.bridge.enable_ip_masquerade']=='false')
record['network']='3 internal bridges, IP masquerading disabled. No default routes or host port bindings.'
# A healthy container can still be waiting for the remote IKE responder.
started = time.monotonic()
while True:
    record['tunnel']=docker('exec','scp-g03-m1-gw-branch-1','swanctl','--list-sas')
    if all(s in record['tunnel'] for s in ('ESTABLISHED','INSTALLED','10.3.2.0/24','10.3.1.0/24')):
        break
    if time.monotonic()-started > 60:
        raise RuntimeError('gw-branch did not install its campus tunnel within 60 seconds')
    time.sleep(1)
record['tunnel_wait_seconds'] = round(time.monotonic()-started,2)
record['status']='PASS'
if os.environ.get('SCP_DEMO')!='1':
    (ROOT/'evidence/sanitized_logs/runtime_review.json').write_text(json.dumps(record,indent=2)+'\n')
print('PASS: six healthy nodes, gateway forwarding, isolated networks, role volumes, 0600 keys and installed tunnel.')
