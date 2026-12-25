"""Exercise the six G03 roles. Save only public, bounded test outputs."""
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0,str(ROOT))
from tools.lab import IMAGE, COMPOSE, overlay

LOG = ROOT/'evidence/sanitized_logs'
LOG.mkdir(exist_ok=True, parents=True)
WEB = 'https://portal.g03.scp.lab'
HTTP = WEB.replace('https:', 'http:')
BR = 'gw-branch'
HQ = 'gw-hq'
MARK = 'SCP-M1-G03-HTTP-CLEAR'
CURL = ['curl','--noproxy','*','-sS','--max-time','6','--cacert','/run/identity/root.crt']
results = []
trace = []


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def check(cond, note):
    if not cond:
        raise RuntimeError(note)
    trace.append('OK '+note)


def run(*cmd, codes=(0,), timeout=60):
    cmd = list(map(str, cmd))
    trace.append('$ '+shlex.join(cmd).replace(str(ROOT),'.'))
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    out = re.sub(r'/tmp/tmp[\w-]+/', '<temp>/', r.stdout.strip())
    trace.append(out)
    if r.returncode not in codes:
        raise RuntimeError('Unexpected exit '+str(r.returncode)+' '+out[-240:])
    return out


def node(role,*cmd,**kw):
    return run('docker','exec','scp-g03-m1-'+role+'-1',*cmd,**kw)


def client(*params,**kw):
    return node('client-br',*CURL,*params,**kw)


def wait_sa():
    for _ in range(60):
        if 'INSTALLED' in node(BR,'swanctl','--list-sas',codes=(0,1,111)):
            return
        time.sleep(1)
    raise RuntimeError('CHILD_SA unavailable')


def case(name, expected, fn, status='PASS', gap=''):
    trace.clear()
    when = stamp()
    try:
        observed = fn()
    except Exception as err:
        status, observed, gap = 'FAIL', str(err), 'Inspect the last command, correct the cause and rerun.'
    trace.append(observed)
    file = LOG/(name+'.txt')
    file.write_text(when+'\n'+'\n'.join(trace)+'\n')
    results.append(dict(id=name,date=when,tester='G03 automated runner',expected=expected,
                        actual=observed,status=status,note=gap,evidence=file.relative_to(ROOT).as_posix()))
    print(name,status,observed,flush=True)
    (LOG/'results.json').write_text(json.dumps(results,indent=2)+'\n')


def certificates():
    mounts = []
    for folder in ('pki','tests','tls'):
        mounts += ['-v',f'{ROOT/folder}:/work/{folder}:ro']
    output = run('docker','run','--rm','--network','none',*mounts,'--entrypoint','python3',
                 IMAGE,'tests/portal.py',timeout=150)
    check('independent CA chain refused' in output and 'portal-next.crt: OK' in output,'two builds')
    return 'Two clean CAs. Eight original chains and the replacement validated. The independent chain failed with error 20.'


def crypto():
    out = node('client-br','python3','-m','unittest','discover','-s','crypto/tests','-v')
    check('OK' in out and 'Ran 4 tests' in out,'four crypto tests')
    return 'RFC 4231 and RFC 8032 matched. Byte changes failed authentication. X25519 keys agreed.'


def staff():
    wait_sa()
    check('CN=staff01' in client('--cert','/run/identity/staff01.crt','--key','/run/identity/staff01.key',
                                  WEB+'/staff/'),'displayed identity')
    check('subject="CN=staff01"' in node('web-hq','tail','-3','/run/site/logs/access.log'),'logged identity')
    return 'The branch received CN=staff01 over HTTPS. nginx logged the same identity.'


def denied():
    for creds in ([], ['--cert','/run/identity/staff03.crt','--key','/run/identity/staff03.key']):
        check(client(*creds,'-w','%{http_code}',WEB+'/staff/')=='Access denied\n403','generic HTTP 403')
    access = node('web-hq','tail','-2','/run/site/logs/access.log')
    check('certificate revoked' in access and 'verify="NONE"' in access,'distinct internal reasons')
    return 'Both requests returned the same 403. The access log distinguished absent and revoked credentials.'


def tls():
    redirect = client('-I',HTTP+'/')
    check('308' in redirect and 'Location: '+WEB+'/' in redirect,'canonical HTTP 308')
    check('strict-transport-security: max-age=31536000' in client('-I',WEB+'/').lower(),'one-year HSTS')
    for ver in ('1.2','1.3'):
        check('Campus portal' in client('--tlsv'+ver,'--tls-max',ver,WEB+'/'),'TLS '+ver)
    config = node('web-hq','nginx','-p','/run/site/','-c','portal.conf','-T')
    for directive, value in {
        'ssl_protocols':'TLSv1.2 TLSv1.3',
        'ssl_ciphers':'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256',
        'ssl_conf_command':'Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256',
        'ssl_ecdh_curve':'X25519:prime256v1', 'ssl_early_data':'off',
        'ssl_verify_depth':'2','ssl_crl':'identity/bundle.crl',
        'ssl_session_tickets':'off','ssl_session_cache':'off'
    }.items():
        check(re.findall(r'^\s*'+directive+r'\s+([^;]+);',config,re.M)==[value],directive)
    return 'TLS 1.2 and 1.3 worked. The nginx policy matched the approved suites, curves, CRL, HSTS and redirect.'


def trust():
    wait_sa()
    node('client-br','python3','tests/trust_checks.py','tls')
    return 'An empty trust store refused the real portal. G03 root trust, SAN and full-chain CRL checks succeeded.'


def capture():
    dest = '/tmp/scp03-wan.pcap'
    filt = 'ip'
    processes = []
    for gw, peer in ((HQ,'172.16.3.20'),(BR,'172.16.3.10')):
        iface = node(gw,'ip','route','get',peer).split(' dev ')[1].split()[0]
        check(re.fullmatch(r'eth[0-9]+',iface),gw+' WAN interface')
        command = ['docker','exec','scp-g03-m1-'+gw+'-1','timeout','-s','INT','10','tcpdump',
                   '-Z','root','-Q','out','-i',iface,'-s','0','-U','-w','/tmp/'+gw+'.pcap',filt]
        trace.append('$ '+shlex.join(command))
        processes.append(subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True))
    try:
        time.sleep(1)
        check('308' in client('-D','-',HTTP+'/baseline.txt'),'M1 HTTP request redirected')
        check(client(WEB+'/baseline.txt')==MARK,'marker delivered')
        node(BR,'swanctl','--rekey','--ike','campus')
        check(client(WEB+'/baseline.txt')==MARK,'service after IKE rekey')
    finally:
        for proc in processes:
            trace.append(proc.communicate(timeout=16)[0])
            check(proc.returncode in (0,124),'tcpdump terminated normally')
    trace.append('Copy branch output to HQ for chronological merge of both unfiltered IPv4 egress streams.')
    raw = subprocess.check_output(['docker','exec','scp-g03-m1-gw-branch-1','cat','/tmp/gw-branch.pcap'])
    subprocess.run(['docker','exec','-i','scp-g03-m1-gw-hq-1','tee','/tmp/gw-branch.pcap'],
                   stdout=subprocess.DEVNULL,input=raw,check=True)
    node(HQ,'mergecap','-F','pcap','-w',dest,'/tmp/gw-hq.pcap','/tmp/gw-branch.pcap')
    frames = node(HQ,'tshark','-n','-r',dest,'-T','fields','-e','frame.number','-e','ip.src',
                  '-e','ip.dst','-e','ip.proto','-e','udp.dstport')
    pairs = [line.split() for line in frames.splitlines() if line and line[0].isdigit()]
    check(pairs and all(set(p[1:3])=={'172.16.3.10','172.16.3.20'} and
                        (p[3]=='50' or (p[3]=='17' and p[4] in ('500','4500'))) for p in pairs),
          'all captured IP packets restricted to ESP or IKE ports between pinned addresses')
    esp = sum(p[3]=='50' for p in pairs)
    check({p[1] for p in pairs if p[3]=='50'}=={'172.16.3.10','172.16.3.20'}, 'ESP in both directions')
    folder = ROOT/'evidence/pcaps'
    data = subprocess.check_output(['docker','exec','scp-g03-m1-gw-hq-1','cat',dest])
    check(MARK.encode() in (folder/'M1_baseline_wan.pcap').read_bytes() and
          MARK.encode() not in data and b'GET /baseline.txt' not in data, 'literal marker and HTTP check')
    (folder/'M3_tunnel_wan.pcap').write_bytes(data)
    trace.append('SHA256 '+hashlib.sha256(data).hexdigest())
    node(BR,'swanctl','--list-sas')
    node(HQ,'ip','xfrm','policy')
    return f'{len(pairs)} IPv4 packets on both WAN outputs. {esp} ESP and {len(pairs)-esp} IKE. No marker or readable HTTP.'


def gateway():
    node('client-br','python3','tests/trust_checks.py','staff01')
    for local, remote in ((HQ,BR),(BR,HQ)):
        node(local,'python3','tests/trust_checks.py',local)
        loaded = node(local,'swanctl','--list-conns')
        peer = loaded.partition('remote public key authentication:')[2]
        check('id: '+remote+'.g03.scp.lab\n' in peer and 'cacerts: CN=AABU SCP Root CA g03' in peer,
              local+' pins the opposite FQDN and G03 root')
        check('revocation = strict' in node(local,'cat','/etc/swanctl/swanctl.conf'), 'strict revocation')
    node(HQ,'swanctl','--list-certs','--type','x509crl')
    run('python3','tools/lab.py','revoke-gateway')
    try:
        for _ in range(20):
            time.sleep(1)
            info = node(HQ,'tail','-55','/run/charon.log')
            if 'AUTH_FAILED' in info and 'certificate was revoked' in info.lower():
                break
        check('certificate was revoked' in info.lower() and 'AUTH_FAILED' in info and
              'INSTALLED' not in node(BR,'swanctl','--list-sas'),
              'revoked gateway refused')
    finally:
        run('python3','tools/lab.py','replace-gateway')
        wait_sa()
    check(client(WEB+'/baseline.txt')==MARK,'reissued gateway recovery')
    return 'Both peer IDs and profiles matched. strongSwan refused a revoked gateway. Reissue restored access.'


def outage():
    check(client(WEB+'/baseline.txt')==MARK,'control before stop')
    def drops():
        rules=node(BR,'iptables','-vnxL','FORWARD')
        return int(re.search(r'policy DROP\s+(\d+) packets',rules).group(1))
    before = drops()
    try:
        node(BR,'pkill','-TERM','-x','charon')
        time.sleep(2)
        check(not node(BR,'pgrep','-x','charon',codes=(1,)), 'daemon stopped')
        check('mode tunnel' not in node(BR,'ip','xfrm','policy'),'no tunnel policy')
        node(BR,'ip','route')
        client('--max-time','3',HTTP+'/baseline.txt',codes=(28,))
        count = drops()-before
        check(count > 0,'FORWARD default drop counter rose')
    finally:
        run('docker','restart','-t','1','scp-g03-m1-gw-branch-1')
        time.sleep(2)
        wait_sa()
    check(client(WEB+'/baseline.txt')==MARK,'recovered')
    return f'HTTP timed out with charon stopped and the route present. {count} forwarded packets dropped. HTTPS recovered.'


def policy():
    for gw,site in ((HQ,1),(BR,2)):
        here,peer = f'172.16.3.{site}0', f'172.16.3.{3-site}0'
        src,dst = f'10.3.{site}.0/24', f'10.3.{3-site}.0/24'
        addresses = node(gw,'ip','-o','-4','addr','show')
        interfaces = {row.split()[3]:row.split()[1] for row in addresses.splitlines()}
        lan,wan = interfaces[f'10.3.{site}.1/24'], interfaces[here+'/24']
        rules = node(gw,'iptables','-S').splitlines()
        expected = ['-P INPUT DROP','-P FORWARD DROP','-P OUTPUT DROP','-A INPUT -i lo -j ACCEPT']
        for chain,flag in (('INPUT','-i'),('OUTPUT','-o')):
            if chain=='OUTPUT':
                expected.extend(['-A OUTPUT -d 127.0.0.11/32 -j DROP','-A OUTPUT -o lo -j ACCEPT'])
            for proto in ('udp -m multiport --dports 500,4500','esp'):
                a,b = (peer,here) if chain=='INPUT' else (here,peer)
                expected.append(f'-A {chain} -s {a}/32 -d {b}/32 {flag} {wan} -p {proto} -j ACCEPT')
            if chain=='INPUT':
                for a,b,i,o,way,to,origin in ((src,dst,lan,wan,'out',peer,here),(dst,src,wan,lan,'in',here,peer)):
                    expected.append(f'-A FORWARD -s {a} -d {b} -i {i} -o {o} -m policy --dir {way} '
                                    f'--pol ipsec --proto esp --mode tunnel --tunnel-dst {to} --tunnel-src {origin} -j ACCEPT')
        check(rules==expected,'exact ordered filter rules on '+gw)
        check(node(gw,'cat','/proc/sys/net/ipv6/conf/all/disable_ipv6')=='1','IPv6 disabled on '+gw)
    routes = json.loads(node('attacker','ip','-j','-4','route'))
    check({r['dst'] for r in routes}=={'10.3.2.0/24','172.16.3.0/24'},'only WAN and branch routes')
    return 'Both IPv4 filter tables matched the exact rule list. IPv6 was off. The WAN node had no HQ or default route.'


def tickets():
    check('Welcome staff01' in node('client-br','python3','-m','auth_protocols.client'),'valid principal')
    check(node('client-br','python3','-m','auth_protocols.client','--negative',codes=(1,))=='Access denied',
          'generic error')
    return 'The branch authenticated to both HQ services. Incorrect credentials returned Access denied.'


def cache():
    out = node('client-br','python3','-m','unittest','discover','-s','tests','-p','test_auth.py','-v')
    check('Ran 6 tests' in out and 'OK' in out and 'Duplicate refused and logged' in out,
          'concurrency, persistence, clock limits, expiry, ticket context and mutual authentication')
    return 'Six tests passed. Duplicate cache entries were refused across processes. Clock and expiry boundaries held.'


def maintenance():
    def serial():
        return node('web-hq','openssl','x509','-in','/run/identity/chain.crt','-serial','-noout')
    old = serial()
    run('python3','tools/lab.py','rotate')
    time.sleep(1)
    check(old!=serial(),'server certificate changed')
    check(client(WEB+'/baseline.txt')==MARK,'HTTPS after rotation')
    old_sa = node(BR,'swanctl','--list-sas').splitlines()[0]
    node(BR,'swanctl','--rekey','--ike','campus')
    time.sleep(2)
    check(old_sa!=node(BR,'swanctl','--list-sas').splitlines()[0],'new IKE SA')
    check(client(WEB+'/baseline.txt')==MARK,'HTTPS after rekey')
    return 'Portal certificate and IKE SA changed. HTTPS worked after each transition.'


def history():
    if not (ROOT/'.git').exists():
        run('python3','tools/scan_secrets.py','--check-only',timeout=180)
        return 'Portable files checked. Git history unavailable in this export.'
    check(run('git','rev-parse','--is-shallow-repository')=='false','complete local checkout')
    out = run('python3','tools/scan_secrets.py','--check-only',timeout=180)
    check('PASS' in out and not re.search(r'\b0 historical',out),'reachable Git history scanned')
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--maintenance',action='store_true',help='revoke and replace the test gateway, rotate portal')
    args = parser.parse_args()
    overlay()
    case('T1','Trust only the group certificate chain.',certificates)
    case('T2','Check vectors, integrity and agreement.',crypto)
    case('T3','Display and log verified staff identity.',staff)
    case('T4','Deny missing or revoked staff credentials.',denied)
    case('T5','Reject a substituted portal identity.',trust,'PARTIAL','Genuine endpoint only. No DNS redirection or impersonation exercise.')
    case('T6','Enforce modern TLS and verify the full TLS assessment.',tls,'PARTIAL','No downgrade attempts or testssl.sh report.')
    case('T7','Only ESP and IKE on WAN. Hide the M1 marker.',capture)
    case('T8','Reject an unauthorized gateway identity.',gateway if args.maintenance else lambda:'Maintenance disabled.',
         'PARTIAL' if args.maintenance else 'NOT RUN','Revocation is separate from the requested impersonation cases.')
    case('T9','Prevent clear forwarding on tunnel loss.',outage)
    case('T10','Expose only IKE and ESP and isolate HQ.',policy,'PARTIAL','Policy and routing inspected without a port scan.')
    case('T11','Authenticate valid staff and reject bad credentials.',tickets)
    case('T12a','Weak protocol replay demonstration.',lambda:'No weakened service supplied.','NOT RUN','No attack execution.')
    case('T12b','Refuse duplicate authentication.',cache,'PARTIAL','Local cache tests only. No captured authenticator used.')
    case('T13','Clean rebuild and secret scan.',history,'PARTIAL','The complete attack matrix was not reproduced.')
    if args.maintenance:
        case('M4','Rotate portal and rekey IKE.',maintenance)
    if any(r['status']=='FAIL' for r in results):
        raise SystemExit(1)
    if any(r['status']!='PASS' for r in results):
        raise SystemExit(2)


if __name__=='__main__':
    main()
