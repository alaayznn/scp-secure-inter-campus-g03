"""End-to-end PKI, rotation and TLS exercise on loopback only."""
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pki.manage import ssl as openssl, roles, SSL

NAME = 'portal.g03.scp.lab'


def check(condition, note):
    if not condition:
        raise RuntimeError(note)
    print('OK', note, flush=True)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def run(tmp, export):
    ca = tmp/'ca'
    site = tmp/'site'
    public = site/'public'
    ident = site/'identity'
    for d in (site/'logs', site/'temp', ident):
        d.mkdir(parents=True)
    tmp.chmod(0o711)
    shutil.copytree(ROOT/'tls/html', site/'html')
    nginx = os.environ.get('SCP_NGINX') or shutil.which('nginx')
    if not nginx:
        raise SystemExit('Set SCP_NGINX to nginx executable')
    print(openssl('version'))
    print(subprocess.run([nginx, '-v'], capture_output=True, text=True).stderr.strip())
    def manage(*args):
        subprocess.run([sys.executable, ROOT/'pki/manage.py', *args], check=True,
                       env=dict(os.environ, SCP_CA=str(ca), SCP_PUBLIC=str(public)))
    manage('build', '--defer')
    os.chdir(ca)
    for role in ['root/root', 'issuing/issuing', *[n for n in roles if n!='portal-next']]:
        print(openssl('verify', '-CAfile', 'root/root.crt', '-untrusted',
                      'issuing/issuing.crt', role+'.crt'))
    for n in ('staff01','staff02','staff03','portal'):
        print(openssl('verify','-CAfile','root/root.crt','-untrusted','issuing/issuing.crt',
                      '-crl_check_all','-CRLfile','bundle.crl','-purpose',
                      'sslserver' if n=='portal' else 'sslclient',n+'.crt'))
    # A separate local trust anchor checks isolation between independent clean builds.
    other = tmp/'other'
    subprocess.run([sys.executable, ROOT/'pki/manage.py','build'],check=True,
                   env=dict(os.environ, SCP_CA=str(other), SCP_PUBLIC=str(tmp/'other-public')))
    res = openssl('verify','-CAfile','root/root.crt','-untrusted',other/'issuing/issuing.crt',
                  other/'portal.crt',negative=True)
    check('verification failed' in res,'independent CA chain refused')
    print(res.replace(str(other),'<second-build>'))
    for gw in ('gw-hq','gw-branch'):
        print(openssl('verify','-CAfile','root/root.crt','-untrusted','issuing/issuing.crt',
                      '-crl_check_all','-CRLfile','bundle.crl','-verify_hostname',gw+'.g03.scp.lab',gw+'.crt'))
    hp, sp = port(), port()
    while hp == sp:
        sp = port()
    config = (ROOT/'tls/nginx/portal.conf').read_text().replace('listen 80',f'listen 127.0.0.1:{hp}').replace(
        'listen 443',f'listen 127.0.0.1:{sp}')
    (site/'portal.conf').write_text(config)
    issuer = Path('issuing/issuing.crt').read_bytes()
    root = Path('root/root.crt').read_bytes()
    (ident/'root.crt').write_bytes(root)
    (ident/'trust.crt').write_bytes(root+issuer)
    def deploy(name):
        for p in (public, public/'crl'):
            p.chmod(0o755)
        for p in (public/'crl').glob('*.crl'):
            p.chmod(0o644)
        shutil.copyfile('bundle.crl',ident/'bundle.crl')
        shutil.copyfile(name+'.key',ident/'portal.key')
        (ident/'chain.crt').write_bytes(Path(name+'.crt').read_bytes()+issuer)
    deploy('portal')
    argv = [nginx, '-p', site.as_posix()+'/', '-c', 'portal.conf']
    def signal(flag):
        subprocess.run([*argv, '-s', flag], cwd=site, check=True,timeout=10)
    def request(path='/', staff=None, version=None, host=NAME, tls=True):
        with socket.create_connection(('127.0.0.1', sp if tls else hp), 3) as raw:
            sock, sn = raw, ''
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations('root/root.crt')
                if version:
                    ctx.minimum_version = ctx.maximum_version = version
                if staff:
                    chain = ca/(staff+'.chain')
                    chain.write_bytes(Path(staff+'.crt').read_bytes()+issuer)
                    ctx.load_cert_chain(chain, staff+'.key')
                sock = ctx.wrap_socket(raw, server_hostname=host)
                sn = sock.getpeercert()['serialNumber']
            with sock:
                sock.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
                response = http.client.HTTPResponse(sock)
                response.begin()
                return response.status, response.read(), response.headers, sn
    def wait_for(pred):
        for _ in range(60):
            try:
                if pred():
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.1)
        raise RuntimeError('nginx did not reach required state')
    subprocess.run([*argv, '-t'],cwd=site,check=True)
    proc = subprocess.Popen([*argv,'-g','daemon off;'],cwd=site)
    try:
        wait_for(lambda: request()[0]==200)
        status, body, headers, sn = request()
        check(status==200 and b'Campus portal' in body and headers.get('Strict-Transport-Security')=='max-age=31536000','public HTTPS and HSTS')
        for v in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            check(request(version=v)[0]==200,v.name)
        status, _, headers, _ = request('/staff/',tls=False)
        check(status==308 and headers['Location']=='https://'+NAME+'/staff/','canonical redirect')
        check(request('/staff/', 'staff03')[0]==200,'staff03 before revocation')
        manage('revoke','staff03')
        deploy('portal')
        signal('reload')
        wait_for(lambda: request('/staff/','staff03')[0]==403)
        for n in ('staff01','staff02'):
            status, body, _, _ = request('/staff/', n)
            check(status==200 and ('CN='+n).encode() in body, 'T3 verified '+n)
        for url in ('/staff', '/staff/', '/staff/reports', '/%73taff/'):
            for identity in (None,'staff03'):
                check(request(url,identity)[:2]==(403,b'Access denied\n'), f'T4 {url} {identity} generic 403')
        for n in ('root','issuing'):
            status, body, _, _ = request('/crl/'+n+'.crl',host='pki.g03.scp.lab',tls=False)
            check(status==200 and body==(public/'crl'/(n+'.crl')).read_bytes(), n+' CRL bytes')
        result = openssl('verify','-CAfile','root/root.crt','-untrusted','issuing/issuing.crt',
                         '-CRLfile','bundle.crl','-crl_check_all','staff03.crt',negative=True)
        check('certificate revoked' in result, 'OpenSSL revocation error 23')
        print(result)
        manage('issue','portal','portal-next')
        print(openssl('verify','-CAfile','root/root.crt','-untrusted','issuing/issuing.crt','-purpose','sslserver','-verify_hostname',NAME,'portal-next.crt'))
        deploy('portal-next')
        signal('reload')
        serials = [request()[3] for _ in range(12)]
        wait_for(lambda: request()[3]!=sn)
        print('Portal serial',sn,'=>',request()[3], 'successful requests during reload', len(serials))
        check(request('/staff/','staff01')[0]==200, 'post-rotation staff access')
        logs = (site/'logs/access.log').read_text()
        for term in ['subject="CN=staff01"', 'verify="NONE"', 'certificate revoked']:
            check(term in logs,'nginx log '+term)
        print('\n'.join(x for x in logs.splitlines() if '/staff/' in x)[:1600])
        if export:
            for folder in ['crl','public']:
                shutil.copytree(public/folder, ROOT/'pki'/folder, dirs_exist_ok=True)
            shutil.copyfile(public/'certs_inventory.md', ROOT/'pki/certs_inventory.md')
    finally:
        if proc.poll() is None:
            signal('quit')
            proc.wait(12)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        try:
            run(Path(tmp), '--export' in sys.argv)
        finally:
            os.chdir(ROOT)
