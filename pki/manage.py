"""Offline OpenSSL CA. All signing state is external to the checkout."""
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
SSL = shutil.which('openssl') or 'C:/Program Files/Git/mingw64/bin/openssl.exe'
os.environ['SCP_SAN'] = 'DNS:unused.invalid'
roles = {'portal': 'portal', 'portal-next': 'portal', 'gw-hq': 'gateway',
         'gw-branch': 'gateway', **{f'staff{i:02}': 'staff' for i in range(1, 4)}}


def ssl(*args, negative=False):
    r = subprocess.run([SSL, *args], capture_output=True, text=True)
    if (r.returncode != 0) != negative:
        raise RuntimeError(str(args) + '\n' + r.stderr + r.stdout)
    return (r.stdout + (r.stderr if negative else '')).strip()


def config(ca):
    return str(BASE / f'openssl_{ca}.cnf')


def unlock(name):
    return Path(os.environ['SCP_UNLOCK'])/name if 'SCP_UNLOCK' in os.environ else Path(name)/'unlock'


def init_ca(name):
    p = Path(name)
    p.mkdir()
    (p/'index').touch()
    (p/'number').write_text('1000\n')
    unlock(name).write_text(secrets.token_hex(32)+'\n')
    key = f'{name}/{name}.key'
    ssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384',
        '-aes-256-cbc', '-pass', f'file:{unlock(name)}', '-out', key)
    args = ['req', '-config', config(name), '-new', '-sha384', '-key', key,
            '-passin', f'file:{unlock(name)}', '-subj', f'/CN=AABU SCP {name.title()} CA g03']
    if name == 'root':
        ssl(*args, '-x509', '-days', '1825', '-set_serial', '0x'+secrets.token_hex(16),
            '-extensions', 'root_profile', '-out', 'root/root.crt')
    else:
        ssl(*args, '-out', 'issuing/request.csr')
        sign('root', '-in', 'issuing/request.csr', '-extensions', 'issuing_profile',
             '-days', '730', '-out', 'issuing/issuing.crt')


def sign(ca, *args):
    ssl('ca', '-batch', '-notext', '-rand_serial', '-config', config(ca),
        '-passin', f'file:{unlock(ca)}', *args)


def issue(profile, name):
    if roles.get(name) != profile or Path(name+'.key').exists():
        raise ValueError('Unapproved or existing identity')
    cn = name
    if profile == 'staff':
        san = f'email:{name}@g03.scp.lab'
    elif profile == 'gateway':
        cn = name+'.g03.scp.lab'
        san = 'DNS:'+cn+',IP:172.16.3.'+('10' if name == 'gw-hq' else '20')
    else:
        cn = 'portal.g03.scp.lab'
        san = 'DNS:'+cn
    os.environ['SCP_SAN'] = san
    ssl('x509', '-in', 'issuing/issuing.crt', '-noout', '-checkend', str(365*86400))
    ssl('req', '-config', config('issuing'), '-new', '-newkey', 'ec',
        '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', name+'.key',
        '-subj', '/CN='+cn, '-addext', 'subjectAltName='+san, '-out', name+'.csr')
    sign('issuing', '-in', name+'.csr', '-extensions', profile, '-days', '365',
         '-out', name+'.crt')


def refresh(ca):
    sign(ca, '-gencrl', '-out', ca+'.new')
    ssl('crl', '-in', ca+'.new', '-verify', '-CAfile', f'{ca}/{ca}.crt', '-noout')
    Path(ca+'.new').replace(ca+'.crl')
    if ca == 'issuing':
        Path('bundle.crl').write_bytes(Path('issuing.crl').read_bytes()+Path('root.crl').read_bytes())


def export(dest):
    dest.mkdir(exist_ok=True, parents=True)
    (dest/'crl').mkdir(exist_ok=True)
    (dest/'public').mkdir(exist_ok=True)
    rows = ['# Group 03 certificate inventory', '',
            '| Name | Serial (hex) | Subject | SAN | Issuer | Expires UTC | State |',
            '|---|---|---|---|---|---|---|']
    revoked = {int(l.split('\t')[3], 16) for l in Path('issuing/index').read_text().splitlines()
               if l.startswith('R\t')}
    entries = {'root': Path('root/root.crt'), 'issuing': Path('issuing/issuing.crt')}
    entries.update({n: Path(n+'.crt') for n in roles if Path(n+'.crt').is_file()})
    serials = set()
    for n, f in entries.items():
        shutil.copyfile(f, dest/'public'/(n+'.cert.pem'))
        info = ssl('x509', '-in', f, '-noout', '-serial', '-subject', '-issuer', '-enddate')
        sn, sub, issuer, end = [x.split('=', 1)[1] for x in info.splitlines()]
        if int(sn, 16) in serials:
            raise ValueError('Duplicate serial')
        serials.add(int(sn, 16))
        san = ssl('x509', '-in', f, '-noout', '-ext', 'subjectAltName').splitlines()[-1].strip() if n in roles else 'CA'
        status = 'revoked' if int(sn, 16) in revoked else 'valid'
        rows.append(f'| {n} | {sn} | {sub} | {san} | {issuer} | {end} | {status} |')
        (dest/'public'/(n+'.txt')).write_text(ssl('x509', '-in', f, '-noout', '-text')+'\n')
    for ca in ['root', 'issuing']:
        out = dest/'crl'/(ca+'.crl')
        ssl('crl', '-in', ca+'.crl', '-outform', 'DER', '-out', str(out)+'.tmp')
        Path(str(out)+'.tmp').replace(out)
        (dest/'crl'/(ca+'.txt')).write_text(ssl('crl','-in',ca+'.crl','-text','-noout')+'\n')
    (dest/'certs_inventory.md').write_text('\n'.join(rows)+'\n')


def main(op, *args):
    state = Path(os.environ['SCP_CA']).resolve()
    dest = Path(os.environ.get('SCP_PUBLIC', BASE)).resolve()
    if state.is_relative_to(BASE.parent) or dest.is_relative_to(state):
        raise ValueError('Keep signing state outside project and separate from public exports')
    os.umask(0o077)
    if op == 'build':
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(state.iterdir()):
            raise ValueError('An empty signing directory is required')
    os.chdir(state)
    with open('.busy', 'xb') as lock:
        try:
            if op == 'build':
                init_ca('root')
                init_ca('issuing')
                for n, profile in roles.items():
                    if n != 'portal-next':
                        issue(profile, n)
                refresh('root')
                if '--defer' not in args:
                    sign('issuing', '-revoke', 'staff03.crt')
                refresh('issuing')
            elif op == 'issue':
                issue(*args)
            elif op == 'revoke' and len(args) == 1 and args[0] in roles:
                sign('issuing', '-revoke', args[0]+'.crt')
                refresh('issuing')
            elif op in ('rotate','replace-gateway'):
                name = 'portal' if op == 'rotate' else 'gw-branch'
                if name == 'gw-branch':
                    text = ssl('x509','-in',name+'.crt','-serial','-noout')
                    if not any(l.startswith('R\t') and int(l.split('\t')[3],16)==int(text.split('=')[1],16)
                               for l in Path('issuing/index').read_text().splitlines()):
                        raise ValueError('Replace only a revoked test gateway')
                archive = Path('archive') / secrets.token_hex(12)
                archive.mkdir(parents=True)
                for suffix in ('.key','.csr','.crt'):
                    Path(name+suffix).rename(archive/(name+suffix))
                issue(roles[name],name)
                if name == 'portal':
                    sign('issuing','-revoke',str(archive/'portal.crt'),'-crl_reason','superseded')
                    refresh('issuing')
            elif op == 'refresh':
                refresh('root')
                refresh('issuing')
            else:
                raise ValueError('Use build [--defer], issue PROFILE NAME, revoke NAME or refresh')
            export(dest)
        finally:
            lock.close()
            Path('.busy').unlink()


if __name__ == '__main__':
    main(*sys.argv[1:])
