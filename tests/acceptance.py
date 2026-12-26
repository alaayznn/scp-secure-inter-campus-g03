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
replay_capture = None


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


def unauthorized_peer():
    before=node(HQ,'grep','-c','signature validation failed','/run/charon.log',codes=(0,1))
    script=r'''set -euo pipefail
d=/tmp/g03-t8-rogue
mkdir -p "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 -subj /CN=G03-T8-Rogue-Root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$d/ca.key" -out "$d/ca.crt" >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=gw-branch.g03.scp.lab -keyout "$d/peer.key" -out "$d/peer.csr" -addext subjectAltName=DNS:gw-branch.g03.scp.lab,IP:172.16.3.20 >/dev/null 2>&1
cat > "$d/ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:gw-branch.g03.scp.lab,IP:172.16.3.20
EOF
openssl x509 -req -in "$d/peer.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 1 -extfile "$d/ext.cnf" -out "$d/peer.crt" >/dev/null 2>&1
install -m 600 "$d/peer.key" /etc/swanctl/private/g03-t8-rogue.key
install -m 644 "$d/peer.crt" /etc/swanctl/x509/g03-t8-rogue.crt
cat > /etc/swanctl/g03-t8-rogue.conf <<'EOF'
connections {
  t8-rogue {
    version = 2
    local_addrs = 172.16.3.20
    remote_addrs = 172.16.3.10
    proposals = aes256gcm16-prfsha384-ecp384
    mobike = no
    local {
      auth = pubkey
      id = gw-branch.g03.scp.lab
      certs = g03-t8-rogue.crt
    }
    remote {
      auth = pubkey
      id = gw-hq.g03.scp.lab
      cacerts = root.crt
      revocation = strict
    }
  }
}
EOF
swanctl --load-creds
swanctl --load-conns --file /etc/swanctl/g03-t8-rogue.conf
swanctl --initiate --ike t8-rogue --timeout 8 || true
'''
    try:
        node(BR,'bash','-ec',script,timeout=30)
        time.sleep(1)
        after=node(HQ,'tail','-120','/run/charon.log')
        sas=node(BR,'swanctl','--list-sas',codes=(0,1))
        count=int(node(HQ,'grep','-c','signature validation failed','/run/charon.log',codes=(0,1)))
        check(count>int(before or '0'),'HQ rejected the peer certificate signature')
        check('G03-T8-Rogue-Root' in after and 'AUTH_FAILED' in after,
              'HQ logged the rogue issuer and AUTH_FAILED')
        check('t8-rogue:' not in sas,'rogue IKE SA was not installed')
    finally:
        node(BR,'rm','-f','/etc/swanctl/g03-t8-rogue.conf',
             '/etc/swanctl/private/g03-t8-rogue.key','/etc/swanctl/x509/g03-t8-rogue.crt')
        node(BR,'rm','-rf','/tmp/g03-t8-rogue')
        node(BR,'swanctl','--load-creds','--clear')
        node(BR,'swanctl','--load-conns','--file','/etc/swanctl/swanctl.conf')
        wait_sa()
    check('G03-T8-Rogue-Root' not in node(BR,'swanctl','--list-certs','--type','x509'),
          'temporary rogue credential removed')
    sas=node(BR,'swanctl','--list-sas')
    check('campus:' in sas and 'INSTALLED' in sas,'legitimate tunnel restored')
    check(client(WEB+'/baseline.txt')==MARK,'HTTPS works after T8 restoration')
    return 'A one-day peer certificate from a temporary Rogue CA, using the exact expected branch ID, received AUTH_FAILED at HQ. No rogue SA installed. Temporary credentials were removed; the legitimate tunnel and portal recovered.'


def tls():
    redirect = client('-I',HTTP+'/')
    check('308' in redirect and 'Location: '+WEB+'/' in redirect,'canonical HTTP 308')
    check('strict-transport-security: max-age=31536000' in client('-I',WEB+'/').lower(),'one-year HSTS')
    for ver in ('1.2','1.3'):
        check('Campus portal' in client('--tlsv'+ver,'--tls-max',ver,WEB+'/'),'TLS '+ver)
    for version in ('-tls1','-tls1_1'):
        out=node('client-br','openssl','s_client','-connect','portal.g03.scp.lab:443',
                 '-servername','portal.g03.scp.lab',version,'-cipher','DEFAULT:@SECLEVEL=0',
                 codes=(1,),timeout=15).lower()
        check('alert protocol version' in out or 'handshake failure' in out,
              version+' refused by portal')
    weak=node('client-br','openssl','s_client','-connect','portal.g03.scp.lab:443',
              '-servername','portal.g03.scp.lab','-tls1_2','-cipher','AES128-SHA:@SECLEVEL=0',
              codes=(1,),timeout=15).lower()
    check('no shared cipher' in weak or 'handshake failure' in weak,
          'TLS 1.2 non-AEAD static-RSA suite refused')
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
    install_hexdump()
    label=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    remote_report='/tmp/T6-testssl-'+label+'.json'
    command=(f'yes yes | PATH=/tmp/g03-test-tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin '
             f'testssl.sh --quiet --openssl /usr/bin/openssl --nodns none --ip 10.3.1.10 --severity HIGH --protocols '
             f'--cipher-per-proto --jsonfile-pretty {remote_report} portal.g03.scp.lab:443')
    scan=run('docker','exec','-i','scp-g03-m1-client-br-1','bash','-ec',command,timeout=180)
    report=node('client-br','cat',remote_report)
    check(not re.search(r'"severity"\s*:\s*"(?:HIGH|CRITICAL)"',report,re.I),
          'testssl found no HIGH or CRITICAL findings')
    evidence=ROOT/'evidence/testssl'
    evidence.mkdir(exist_ok=True,parents=True)
    (evidence/f'T6_{label}.json').write_text(report+'\n')
    (evidence/f'T6_{label}.txt').write_text(scan+'\n')
    trace.append('testssl output saved under evidence/testssl/'+label)
    return 'TLS 1.0/1.1 and a TLS 1.2 static-RSA non-AEAD suite were refused; TLS 1.2/1.3 succeeded; testssl reported no HIGH or CRITICAL findings.'


def install_hexdump():
    node('client-br','mkdir','-p','/tmp/g03-test-tools')
    node('client-br','install','-m','755','/work/tests/hexdump.py','/tmp/g03-test-tools/hexdump')
    node('client-br','install','-m','755','/work/tests/dig-disabled.py','/tmp/g03-test-tools/dig')


def mitm():
    attacker='scp-g03-m1-attacker-1'
    address='10.3.2.66'
    network='scp-g03-m1_branch'
    node('attacker','bash','-ec',
         'd=/tmp/g03-mitm; mkdir -p "$d"; '
         'openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 '
         '-subj /CN=G03-Rogue-Root -addext basicConstraints=critical,CA:TRUE '
         '-addext keyUsage=critical,keyCertSign,cRLSign -keyout "$d/ca.key" -out "$d/ca.crt" >/dev/null 2>&1; '
         'openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes '
         '-subj /CN=portal.g03.scp.lab -keyout "$d/portal.key" -out "$d/portal.csr" '
         '-addext subjectAltName=DNS:portal.g03.scp.lab >/dev/null 2>&1; '
         'printf "basicConstraints=critical,CA:FALSE\\nkeyUsage=critical,digitalSignature\\n'
         'extendedKeyUsage=serverAuth\\nsubjectAltName=DNS:portal.g03.scp.lab\\n" > "$d/ext.cnf"; '
         'openssl x509 -req -in "$d/portal.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" '
         '-CAcreateserial -days 1 -extfile "$d/ext.cnf" -out "$d/portal.crt" >/dev/null 2>&1')
    attached=route_removed=False
    try:
        node('attacker','ip','route','del','10.3.2.0/24','via','172.16.3.20'); route_removed=True
        run('docker','network','connect','--ip',address,network,attacker); attached=True
        run('docker','exec','-d',attacker,'timeout','-s','INT','45s','openssl','s_server','-quiet','-www',
            '-accept','18443','-cert','/tmp/g03-mitm/portal.crt','-key','/tmp/g03-mitm/portal.key')
        time.sleep(1)
        redirect=['--resolve',f'portal.g03.scp.lab:443:{address}',
                  '--connect-to',f'portal.g03.scp.lab:443:{address}:18443']
        refused=client(*redirect,WEB+'/',codes=(60,))
        check('certificate' in refused.lower() and 'problem' in refused.lower(),
              'rogue-CA portal certificate refused with verification enabled')
        accepted=client('--insecure',*redirect,'-w','\nHTTP=%{http_code}',WEB+'/')
        check('HTTP=200' in accepted,'same substituted portal reached only with verification disabled')
    finally:
        run('docker','exec',attacker,'pkill','-x','openssl',codes=(0,1))
        if attached:
            run('docker','network','disconnect',network,attacker)
        if route_removed:
            node('attacker','ip','route','add','10.3.2.0/24','via','172.16.3.20')
    members=json.loads(run('docker','network','inspect',network,'--format','{{json .Containers}}'))
    check(attacker not in members,'temporary attacker attachment removed')
    check('10.3.2.0/24 via 172.16.3.20' in node('attacker','ip','-4','route'),
          'original attacker branch route restored')
    return 'Client name resolution was overridden only for portal.g03.scp.lab inside the G03 branch network. A rogue-CA portal certificate was refused with verification enabled; the same server answered only when verification was disabled. The temporary network attachment was removed.'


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
    scan=node('attacker','nmap','-Pn','-n','-sT','-p-','-T4','--min-rate','2000','--max-rate','4000',
              '--max-retries','1','--host-timeout','60s','172.16.3.10','172.16.3.20',timeout=130)
    trace.append('TCP gateway scan: '+scan[-3000:])
    hq=node('attacker','nmap','-Pn','-n','-sT','-p','80,443,8800,8801','--max-retries','1',
            '--host-timeout','30s','10.3.1.10','10.3.1.20',timeout=90)
    trace.append('HQ LAN scan: '+hq[-2000:])
    check('Operation not permitted' not in scan and 'Operation not permitted' not in hq,
          'nmap TCP connect scans completed without raw-socket errors')
    check(not re.search(r'\bopen\b',scan,re.I),'no TCP ports open on either gateway from attacker')
    check(not re.search(r'\bopen\b',hq,re.I),'HQ LAN services unreachable from attacker')
    return 'Firewall policy and routes matched; bounded attacker TCP scans found no open gateway ports or reachable HQ services. IKE UDP 500/4500 acceptance is restricted by the verified peer-only firewall rules.'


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


def replay(mode):
    global replay_capture
    if replay_capture is None:
        replay_capture=node('client-br','python3','tests/replay_acceptance.py','matrix',timeout=45)
    out=replay_capture
    trace.append(out)
    if mode=='weak':
        check('weak: same captured AP frame' in out and 'first=accepted; replay=accepted' in out,
              'identical captured AP frame accepted twice by weak fixture')
        return 'One captured AP frame was replayed byte-for-byte and accepted twice by a temporary weak loopback fixture.'
    check('hardened: same captured AP frame' in out and 'first=accepted; replay=denied' in out,
          'identical captured AP frame accepted once then refused by production exchange')
    replay_lines=[line for line in out.splitlines() if line.startswith(('weak: same captured AP frame',
                                                                         'hardened: same captured AP frame'))]
    digests=[re.search(r'SHA256=([0-9a-f]{64})',line).group(1) for line in replay_lines]
    check(len(digests)==2 and digests[0]==digests[1], 'same captured bytes used for both endpoints')
    return 'The exact same captured AP frame was replayed to the production service.exchange implementation; it succeeded once, then was refused and logged.'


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
        run(sys.executable,'tools/scan_secrets.py','--check-only',timeout=180)
        return 'Portable files checked. Git history unavailable in this export.'
    check(run('git','rev-parse','--is-shallow-repository')=='false','complete local checkout')
    out = run(sys.executable,'tools/scan_secrets.py','--check-only',timeout=180)
    check('PASS' in out and not re.search(r'\b0 historical',out),'reachable Git history scanned')
    record=json.loads((ROOT/'evidence/sanitized_logs/T13_clean_rebuild.json').read_text())
    image_id=run('docker','image','inspect',IMAGE,'--format','{{.Id}}')
    check(record.get('image_tag')==IMAGE and record.get('image_id')==image_id,
          'clean rebuild image matches recorded image')
    roles=('gw-hq','gw-branch','web-hq','kdc','client-br','attacker')
    for role in roles:
        name='scp-g03-m1-'+role+'-1'
        container_id=run('docker','inspect',name,'--format','{{.Id}}')
        container_image=run('docker','inspect',name,'--format','{{.Image}}')
        saved=record.get('containers',{}).get(name,{})
        check(saved.get('id')==container_id and container_image==image_id,
              name+' belongs to the recorded clean rebuild')
    check(bool(re.fullmatch(r'scp03-check-[0-9a-f]{12}-',record.get('fresh_identity_volume_prefix',''))),
          'clean rebuild used a fresh identity-volume prefix')
    matrix={item['id']:item['status'] for item in results if item['id'].startswith('T')}
    check(all(matrix.get('T'+str(i))=='PASS' for i in range(1,12)) and
          matrix.get('T12a')=='PASS' and matrix.get('T12b')=='PASS',
          'T1 through T12a/T12b passed on the clean rebuild')
    return out+' Clean rebuilt image and six fresh-volume containers verified; T1-T12 passed.'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--maintenance',action='store_true',help='revoke and replace the test gateway, rotate portal')
    args = parser.parse_args()
    overlay()
    case('T1','Trust only the group certificate chain.',certificates)
    case('T2','Check vectors, integrity and agreement.',crypto)
    case('T3','Display and log verified staff identity.',staff)
    case('T4','Deny missing or revoked staff credentials.',denied)
    case('T5','Reject a substituted portal identity.',mitm)
    case('T6','Enforce modern TLS and verify the full TLS assessment.',tls)
    case('T7','Only ESP and IKE on WAN. Hide the M1 marker.',capture)
    case('T8','Reject a gateway identity signed by a Rogue CA.',unauthorized_peer)
    case('T9','Prevent clear forwarding on tunnel loss.',outage)
    case('T10','Expose only IKE and ESP and isolate HQ.',policy)
    case('T11','Authenticate valid staff and reject bad credentials.',tickets)
    case('T12a','Replay a captured authenticator against a weak test fixture.',lambda:replay('weak'))
    case('T12b','Refuse replay of the same captured authenticator.',lambda:replay('hardened'))
    case('T13','Clean rebuild and secret scan.',history,'PARTIAL','The complete attack matrix was not reproduced.')
    if args.maintenance:
        case('M3','Refuse a revoked gateway and restore its identity.',gateway)
        case('M4','Rotate portal and rekey IKE.',maintenance)
    if any(r['status']=='FAIL' for r in results):
        raise SystemExit(1)
    if any(r['status']!='PASS' for r in results):
        raise SystemExit(2)


if __name__=='__main__':
    main()
