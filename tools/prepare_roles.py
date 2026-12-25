"""Run once inside the network-disabled signing container with role volumes."""
import os
from pathlib import Path
from shutil import copyfile
from auth_protocols.provision import provision

os.umask(0o077)
out = Path('/roles')
ca = Path('/signing')
if not (out/"kdc/tgt.key").is_file():
    provision(out)
for node, names in {'web-hq':['portal'], 'client-br':['staff01','staff02','staff03'],
                    'gw-hq':['gw-hq'], 'gw-branch':['gw-branch']}.items():
    dest = out/node
    for name in names:
        for ext in ['key','crt']:
            copyfile(ca/(name+'.'+ext),dest/(name+'.'+ext))
    for n in ['root','issuing']:
        copyfile(ca/n/(n+'.crt'),dest/(n+'.crt'))
        copyfile(ca/(n+'.crl'),dest/(n+'.crl'))
    copyfile(ca/'bundle.crl',dest/'bundle.crl')
    if node=='web-hq':
        for n in ['root','issuing']:
            copyfile(Path('/published/crl')/(n+'.crl'),dest/(n+'.der'))
        (dest/'chain.crt').write_bytes((dest/'portal.crt').read_bytes()+(dest/'issuing.crt').read_bytes())
        (dest/'trust.crt').write_bytes((dest/'root.crt').read_bytes()+(dest/'issuing.crt').read_bytes())
