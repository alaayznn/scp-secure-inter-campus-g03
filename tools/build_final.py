"""Render dated assessment snapshots from retained public profiles and command traces."""
from pathlib import Path
from html import escape
import json
import hashlib
import re
import shutil
import textwrap
from collections import Counter
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.colors import HexColor
from build_docs import ROOT, CFG, NAVY, BLUE, GRAY, PALE, WIDTH, A4, Diagram, table, arabic_visual

LOG = ROOT/'evidence/sanitized_logs'
DATA = json.loads((LOG/'results.json').read_text())
R = {r['id']:r for r in DATA}
COUNTS = Counter(r['status'] for r in DATA if r['id'].startswith('T'))
TEAM = CFG['members']
DATE = DATA[0]['date'][:10]
TEAL = HexColor('#09695f')
AMBER = HexColor('#90441e')
assert len(R)==15 and all(r['status']!='FAIL' for r in DATA)
assert all((ROOT/r['evidence']).is_file() for r in DATA)
t7 = (LOG/'T7.txt').read_text()
pcap = ROOT/'evidence/pcaps'
digests = [hashlib.sha256((pcap/n).read_bytes()).hexdigest() for n in ('M1_baseline_wan.pcap','M3_tunnel_wan.pcap')]
assert digests[1] in t7
ike = ', '.join(re.findall(r'^(\d+)\s+172\.16\.3\.\d+\s+172\.16\.3\.\d+\s+17\s+500$', t7, re.M))
summary = f"{COUNTS['PASS']} passed, {COUNTS['PARTIAL']} partial and {COUNTS['NOT RUN']} unexecuted"


class Book:
    def __init__(self,name,label):
        path=ROOT/name
        path.parent.mkdir(exist_ok=True,parents=True)
        self.c=canvas.Canvas(str(path),pagesize=A4)
        self.c.setAuthor('Group 03')
        self.c.setTitle(label)
        self.label=label
        self.n=0

    def page(self,title,section):
        c=self.c
        if self.n:
            self.end()
        self.n+=1
        c.bookmarkPage('p'+str(self.n))
        c.addOutlineEntry(title,'p'+str(self.n))
        c.setFillColor(TEAL)
        c.rect(48,791,23,4,fill=1,stroke=0)
        c.setFont('SCP-Bold',9)
        c.drawString(78,790,'G03    /    '+section.upper())
        c.setFont('SCP',9)
        c.drawRightString(547,790,'SCP 1305301     /     '+DATE)
        c.setFont('SCP-Bold',24)
        c.setFillColor(NAVY)
        assert c.stringWidth(title,'SCP-Bold',24)<500,title
        c.drawString(48,747,title)
        self.y=722

    def end(self):
        print(self.label,self.n,round(self.y))
        if self.y<51:
            raise ValueError('Overflow on page '+str(self.n))
        c=self.c
        c.setStrokeColor(HexColor('#c7d8de'))
        c.line(48,45,547,45)
        c.setFillColor(GRAY)
        c.setFont('SCP',8.5)
        c.drawString(48,29,self.label+'     /     Al al-Bayt University')
        c.drawRightString(547,29,f'{self.n:02d}')
        c.showPage()

    def close(self):
        self.end()
        self.c.save()

    def text(self,txt,size=11,face='SCP',color=NAVY):
        p=Paragraph(escape(txt),ParagraphStyle('p',fontName=face,fontSize=size,leading=size*1.45,textColor=color))
        self.flow(p)

    def h(self,txt):
        self.y-=5
        self.text(txt,13,'SCP-Bold',TEAL)

    def flow(self,obj):
        w,h=obj.wrap(WIDTH,720)
        self.y-=h
        obj.drawOn(self.c,48,self.y)
        self.y-=11

    def grid(self,rows,widths=None):
        self.flow(table(rows,widths))

    def code(self,txt,fs=9,leading=12):
        for line in txt.splitlines():
            for chunk in textwrap.wrap(line,int(497/(fs*.6)),replace_whitespace=False,drop_whitespace=False) or ['']:
                self.c.setFillColor(NAVY)
                self.c.setFont('Courier',fs)
                self.y-=leading
                self.c.drawString(48,self.y,chunk)
        self.y-=12

    def roster(self):
        for m in TEAM:
            self.c.setFillColor(PALE)
            self.c.rect(48,self.y-32,499,31,stroke=0,fill=1)
            self.c.setFillColor(NAVY)
            self.c.setFont('SCP-Bold',11)
            self.c.drawString(60,self.y-21,m['student_id'])
            self.c.setFont('SCP',14)
            self.c.drawRightString(535,self.y-21,arabic_visual(m['name']))
            self.y-=33
        self.y-=12

    def results(self,ids):
        self.grid([['Test','Result','Observed outcome']] + [[i,R[i]['status'],R[i]['actual']] for i in ids],[48,77,374])

    def before(self):
        self.page('What crossed the WAN','Packet evidence')
        self.text('The branch requested /baseline.txt in both runs. In M1, the server returned the marker directly over HTTP. The final portal redirects HTTP to HTTPS. The client then verifies the server and receives the same marker inside TLS.')
        self.grid([['Observation','M1 baseline','M3 tunnel'],
                   ['Measurement','7 November 2026, gw-hq WAN, TCP 80','Both gateway WAN outputs, IPv4, ten seconds each'],
                   ['Application','Frame 4 contains the GET. Frame 6 contains HTTP 200 and the body.','The client received HTTP 308, then the original body over HTTPS before and after IKE rekey.'],
                   ['Packet evidence','10 packets, 1,221 bytes. The known string is present.',R['T7']['actual']],
                   ['Interpretation','The WAN can read the application content.','UDP 500 frames '+ike+' carry IKE. ESP carries the remaining sampled packets.']])
        self.h('Why the capture point matters')
        self.text('The first bidirectional observation on gw-hq included inner packets immediately after ESP reception. A gateway can observe decrypted packets locally. The test therefore records every outgoing IPv4 packet on each WAN interface with tcpdump -Q out and merges the two traces in timestamp order. No protocol or port filter excludes unexpected traffic.')
        self.text('The test requires ESP in both directions, validates both outer addresses and checks the raw capture for GET /baseline.txt and SCP-M1-G03-HTTP-CLEAR. A successful client response rules out an empty or idle test. The sample cannot establish confidentiality at every instant.')
        self.h('Capture integrity')
        self.code('M1_baseline_wan.pcap    SHA-256\n'+digests[0]+'\nM3_tunnel_wan.pcap      SHA-256\n'+digests[1],9.5,13)
        self.text('Files are in evidence/pcaps. The original diagnostic and the final measurement are in evidence/sanitized_logs/M3_initial_observation.txt and T7.txt.',9.5,'SCP',GRAY)

    def maintenance(self):
        self.page('Revocation, outage and recovery','Operational verification')
        self.h('Staff certificate')
        self.text('The same staff03 certificate initially opened the staff page. The issuing CA then added its serial to a new signed CRL. After nginx picked up the updated list the response changed to 403. An anonymous request returned the same text. The internal log distinguished a revoked chain from a missing credential.')
        self.code('200  /staff/  SUCCESS                       CN=staff03\n403  /staff/  FAILED:certificate revoked    CN=staff03\n403  /staff/  NONE\n200  /staff/  SUCCESS                       CN=staff01')
        self.text('A reload is asynchronous. The runner waits for the first observed refusal before checking each path. A previously authenticated connection may survive a policy update. Persistent connections and session tickets are disabled here.')
        self.h('Branch gateway and tunnel loss')
        self.text(R['T8']['actual']+' The HQ log contains the serial status and AUTH_FAILED. The test then signs a fresh branch CSR. The subject stays the same and the serial changes.')
        self.text(R['T9']['actual']+' The test checks the remaining route, absence of the daemon and tunnel policy, then compares the FORWARD counters before and after a bounded HTTP request.')
        self.h('Portal rotation and IKE rekey')
        self.text('The loopback run issued a second server key and certificate, reloaded nginx and completed twelve requests during the transition. In the campus lab the runner compared certificate serials and IKE SA identifiers and repeated HTTPS after each change. These samples do not guarantee continuous availability.')
        self.text('Evidence in sanitized_logs includes M2_local.txt, T1.txt, T4.txt, T8.txt, T9.txt and M4.txt. The role replacement deliberately interrupts the lab. Portal reload and IKE rekey are separate operations.',10,'SCP',GRAY)

    def team(self):
        self.page('Individual responsibilities','Team plan')
        self.roster()
        self.h('Proposed allocation')
        self.grid([['Student ID','Technical responsibility','Discussion focus']]+[[m['student_id'],m['planned_role'],q] for m,q in zip(TEAM,[
            'Compare a leaf profile with its issuer. Explain CRL publication, verification depth and the reload window.',
            'Trace a branch request, explain the WAN capture and demonstrate recovery after the daemon stops.',
            'Explain the test vectors, session derivation, ticket lifetimes and the atomic duplicate check.'])],[98,176,225])
        self.h('Contribution record')
        self.text('The table allocates responsibilities for study and discussion. The M1 record identifies 2350906014 as the requester of the baseline run. The later implementation, integration, automated tests and documentation were prepared with Codex. The logs identify the automated runner. Independent implementation or retesting by a named student has not been verified.')
        self.h('Scope of the discussion')
        self.text('All three members should be able to connect a certificate serial to a revocation decision, distinguish TLS from ESP protection and trace a ticket from issuance to service access. The project metadata retains the supplied Arabic spelling and university numbers.')
        self.text('Group 03   /   First semester 2026–2027   /   Roster revised 18 December 2026',10,'SCP',GRAY)


def supplements():
    b=Book('docs/M2/M2_CertProfiles.pdf','M2 certificate profiles')
    for n in ['root','issuing','portal','gw-hq','gw-branch','staff01','staff02','staff03','portal-next']:
        b.page(n+' certificate','OpenSSL x509 inspection')
        b.text('Source    pki/public/'+n+'.cert.pem     /     openssl x509 -text -noout',10,'SCP',TEAL)
        b.code((ROOT/'pki/public'/(n+'.txt')).read_text(),9.1,12.1)
    b.page('Revocation lists','OpenSSL CRL inspection')
    for n in ('root','issuing'):
        b.h(n.title()+' CA')
        b.code((ROOT/'pki/crl'/(n+'.txt')).read_text(),8.8,10.8)
    b.close()
    b=Book('docs/M2/M2_FunctionalTests.pdf','M2 functional tests')
    b.page('Certificate and portal checks','Functional evidence')
    b.text('The scripted loopback exercise uses two fresh OpenSSL hierarchies and the project nginx configuration on local ports. The six-node checks use a separate set of keys. Each public snapshot has its own serial numbers.')
    b.results(['T1','T2','T3','T4','T6'])
    b.h('Verified sequence')
    b.text('The first hierarchy verifies each original chain. A server chain from an independent second hierarchy fails under the first root. The server sends its intermediate. Both supported TLS versions return the public page. The staff log captures the verified subject, and absent and revoked certificates result in the same response.')
    b.text('The crypto tests use RFC 4231 case 1 and RFC 8032 section 7.1. Each byte position of a sealed example is modified in turn. Changed context, signature and MAC are also rejected. Both X25519 participants derive identical output.')
    b.h('Reproduction')
    b.code('python tests/portal.py --export\npython -m unittest discover -s crypto/tests -v\nbash tests/run_all.sh --maintenance')
    b.text('See docs/M2/M2_Demo.mp4 and evidence/sanitized_logs/M2_demo.txt for the 19 December demonstration. M2_local.txt retains the original public profiles. T6 has no scan or downgrade evidence.',10,'SCP',GRAY)
    b.maintenance()
    b.close()
    b=Book('docs/M3/M3_BeforeAfter.pdf','M3 before and after')
    b.before()
    b.maintenance()
    b.close()
    b=Book('contribution/individual_contributions.pdf','Group 03 responsibility plan')
    b.team()
    b.close()


def report():
    b=Book('docs/M4/M4_FinalReport.pdf','Secure Inter-Campus Communication Network')
    b.page('Secure Inter-Campus Communication','Final assessment')
    b.text('Two-campus network   /   First semester 2026–2027',14,'SCP',TEAL)
    b.roster()
    b.h('Executive summary')
    b.text('The branch reached the HQ portal and ticket service through a certificate-authenticated IPsec tunnel. The portal verified staff identities, refused a revoked certificate and continued serving requests during a certificate change. When the branch daemon stopped, the forwarding policy dropped the test traffic.')
    b.text(R['T7']['actual'],15,'SCP-Bold',TEAL)
    b.text('The acceptance matrix has 14 rows because T12 is split in two. The measured status is '+summary+'. The separate M4 maintenance check passed. Results cover the isolated G03 lab on the date above.')
    b.h('Unresolved assessment items')
    b.text('The project includes defensive controls and local validation. It does not include offensive exercises, deliberately weakened services, a testssl.sh comparison or a TLS session-key decryption exercise. The Git export was assembled on 19 December. Formal submission, individual discussion and approval of the lab and repository remain open.')
    b.h('Reading the evidence')
    b.text('The implementation and protocol sections precede the packet comparison. The result tables identify each test. Each ID corresponds to a dated command trace in evidence/sanitized_logs. The accompanying workbooks retain the expected outcomes and coverage limits.',10.5,'SCP',GRAY)
    b.page('Requirements and trust boundaries','Architecture')
    b.flow(Diagram('TOPOLOGY'))
    b.grid([['Actor','Required operation','Decision point'],
            ['Visitor','Read the public portal over verified HTTPS.','Server SAN and root trust. HTTP redirects except for CRLs.'],
            ['Staff member','Open /staff/ and access a separate ticket service.','nginx checks client identity and CRL. KDC and service check independent credentials.'],
            ['Administrator','Issue credentials, rotate keys and reproduce the measurements.','Offline signing volumes, role mounts, logs and the test runner.']])
    b.text('The diagram records the M1 design. In the implementation the offline signer is a temporary container with networking disabled. It exits before the six services start. Each LAN is a different trust boundary. The WAN node at 172.16.3.66 has no HQ route.')
    b.text('FR01–05 cover issuance and web access. FR06–07 cover the tunnel. FR08–10 cover messaging and tickets. FR11 covers rebuild. FR12 remains incomplete because weak variants were omitted.')
    b.page('Threats and data handling','STRIDE review')
    b.text('Likelihood and impact describe the baseline exposure. H means high and M means medium. The complete M1 register contains fourteen entries. The table connects the dominant risks to measured evidence or an explicit gap.')
    b.grid([['Asset and threat','Risk','Control and evidence'],
        ['WAN disclosure','H / H','ESP between gateways and TLS to the portal. Compare T7 with the M1 capture.'],
        ['Portal spoofing','M / H','Root and DNS SAN checks. T1 isolates trust. DNS redirection remains untested.'],
        ['Gateway spoofing','M / H','Pinned peer ID and strict revocation. T8 checks the loaded identities and revoked-chain refusal.'],
        ['Staff privilege escalation','M / H','Verified identity, path checks and generic denial. T3 and T4.'],
        ['Ticket tampering','M / H','Authenticated context and separate direction keys. T12b component tests.'],
        ['Duplicate service action','M / H','Fresh challenges and atomic cache admission. No weak comparison.'],
        ['Availability loss','M / H','Bounded frames and cache. Single-threaded servers limit throughput.'],
        ['Evidence repudiation','M / M','Timestamped commands, explicit tester, capture digests and Git checks.']],[154,60,285])
    b.h('Classification and handling')
    b.grid([['Class','Examples and policy'],['Public','Certificate chains and signed CRLs. Verify issuer signatures and validity before use.'],
        ['Internal','Configurations, synthetic captures, test logs and student identifiers. Restrict distribution to the course.'],
        ['Secret','Signing and role keys, unlock values, account secrets and any session-key log. Keep outside Git. Restrict private files to owner access.']])
    b.page('Certificate hierarchy and profiles','PKI')
    b.text('The offline Root CA signs the intermediate and its own revocation list. The intermediate signs fixed end-entity profiles. OpenSSL creates keys and requests and signs with random serials. The CA ignores unapproved CSR extensions and derives names from the local role list.')
    b.grid([['Profile','Key and validity','Restrictions'],
        ['Root CA','P-384, 1,825 days','Critical CA path length 1. Certificate and CRL signing only.'],
        ['Issuing CA','P-384, 730 days','Critical path length 0. Root CRL endpoint. No additional CA level.'],
        ['Portal','P-256, 365 days','serverAuth. DNS names portal.g03.scp.lab and pki.g03.scp.lab.'],
        ['HQ and branch','P-256, 365 days','IPsec IKE EKU. Each SAN contains its pinned gateway FQDN and WAN address.'],
        ['staff01 to staff03','P-256, 365 days','clientAuth. Unique email SAN per synthetic client. staff03 is revoked.']])
    b.h('Chain verification')
    b.text('T1 creates two independent hierarchies. All original certificates chain to the expected root. Verification of the second server with the first root fails with issuer error 20. The intended server hostname and client or server purposes are checked separately. The issuer refuses a leaf lifetime beyond its own remaining validity.')
    b.h('Public inventory')
    b.text('pki/certs_inventory.md contains the serial, subject, SAN, issuer, expiry and state for all eight initial certificates plus the replacement portal certificate. M2_CertProfiles.pdf reproduces each OpenSSL text dump. The archived loopback credentials and live deployment use different random keys.')
    b.text('The service containers receive no issuing or root private key. The Linux signer uses a restrictive umask and separate state and unlock volumes. The host administrator can nevertheless reach both volumes.')
    b.page('Revocation and trust decisions','Certificate lifecycle')
    b.text('A valid signature alone says nothing about a later compromise. The issuer publishes a signed list of revoked serials for 24 hours. The root list covers the intermediate for 30 days. The lists carry an authority key identifier and a monotonically increasing CRL number.')
    b.h('Distribution and validation')
    b.text('The public HTTP distribution point is pki.g03.scp.lab/crl/issuing.crl. It serves DER. Validators use local PEM copies. nginx reads its bundle on reload. strongSwan reads both signed lists before authentication. The HTTP exception avoids relying on an already validated TLS session to retrieve status.')
    b.grid([['Mechanism','Trade-off'],
        ['CRL','A cached signed list supports offline checks. Revocation remains invisible until a replacement list arrives. Expiry can interrupt service.'],
        ['OCSP','A responder can provide a per-certificate status. Its availability and response freshness become additional dependencies. This lab uses CRLs.'],
        ['Soft failure','Accepting an unknown status preserves connectivity but may admit a compromised credential. The gateway requires a positive status.']])
    b.h('Integration finding')
    b.text('The first CRLs lacked authority key identifiers. strongSwan loaded them but could not match the cached lists to the signing keys and rejected IKE authentication. Adding the identifier to both CA configurations restored local validation without relaxing the strict policy.')
    b.text('Run the refresh operation before expiry. This course deployment does not schedule automatic renewal. A reload can leave previous workers active briefly. Check an actual new connection after changes and terminate affected long-lived sessions when revoking an identity.')
    b.page('Message protection','Cryptographic tool')
    b.text('The CLI accepts binary files and writes to new output paths with owner-only permissions on Linux. Independent keys serve each operation. Existing outputs are refused so that a rejected decryption cannot overwrite a previous result.')
    b.grid([['Operation','Primitive','Evidence'],
        ['sign and verify','Ed25519','RFC 8032 test 1 uses the empty message. The signature matches the published value. A changed message fails.'],
        ['mac and check-mac','HMAC-SHA-256','RFC 4231 case 1 authenticates Hi There. The valid tag succeeds and a changed input or tag fails.'],
        ['encrypt and decrypt','HKDF-SHA-256 and AES-256-GCM','The binary envelope carries a 32-byte salt, 12-byte IV and authenticated ciphertext. One-bit changes at each byte position fail.'],
        ['ecdh','X25519 and HKDF-SHA-256','The context includes both public keys in sorted order. Both parties obtain the same output. A null peer key fails.']])
    b.h('What the checks establish')
    b.text('T2 exercises the library calls used by the CLI. Known-answer tests catch incorrect algorithm or encoding choices. The modification checks also cover the salt, IV, ciphertext and tag. A separate test changes the associated data while keeping the envelope intact.')
    b.h('Limits')
    b.text('A MAC is shared-key evidence. Either holder could have produced it. A signature verifies under a public key whose ownership still needs a trust decision. Agreement alone does not authenticate the peer. This tool assumes authenticated public-key distribution and uses no hand-written cipher implementation.')
    b.text('Source and checks    crypto/scpcrypt.py    /    crypto/tests/test_crypto.py    /    T2.txt',9.5,'SCP',GRAY)
    b.page('HTTPS and staff authentication','TLS')
    b.flow(Diagram('TLS'))
    b.text('The certificate chain contains the portal and issuing CA. The client independently trusts the root and checks the portal name. TLS 1.2 permits ECDHE-ECDSA with AES-GCM. TLS 1.3 permits the two AES-GCM suites. The group list allows X25519 and P-256. Tickets, early data and session caching are disabled.')
    b.h('Why the server requests an optional certificate')
    b.text('The HTTP path arrives after the handshake. The portal therefore requests a client credential globally and requires successful verification for /staff and every descendant. A visitor may read the public page without a certificate. Verification depth is two. The server logs the verified subject and ignores client-supplied identity headers.')
    b.text('The HTTP listener returns 308 to a fixed HTTPS hostname. HSTS lasts 31,536,000 seconds. An explicit CRL host serves only two list paths. T4 checks refusal. T6 confirms both supported versions but does not establish a scanner severity rating.')
    b.page('Certificate-authenticated tunnel','IKEv2 and IPsec')
    b.flow(Diagram('IKE'))
    b.text('The branch initiates from 172.16.3.20 to 172.16.3.10. Each peer pins the other FQDN under g03.scp.lab and requires public-key authentication under the group root. The combined policy checks certificate status before accepting the remote identity.')
    b.grid([['Parameter','Configured value and rationale'],
        ['IKE','AES-256-GCM, PRF HMAC-SHA-384 and ECP-384. IKE rekey at three hours with one hour over-time.'],
        ['ESP','Tunnel mode with AES-256-GCM. The first child derives from the IKE exchange. Child rekeys request ECP-384, targeting 45 minutes with a one-hour hard lifetime.'],
        ['Selectors','10.3.2.0/24 to 10.3.1.0/24 from the branch. HQ reverses the pair. No default selector.'],
        ['Liveness','30-second dead peer detection. The branch initiates and restarts. The HQ gateway responds.']])
    b.text('The WAN input policy accepts only the other gateway on UDP 500/4500 and ESP. Forwarding requires matching XFRM direction, tunnel endpoints and LAN selectors. The branch and HQ host routes use MTU 1380 to avoid oversized TLS records stalling across the tunnel.')
    b.page('Ticket exchange and key confirmation','AS, TGS and AP')
    b.flow(Diagram('KERBEROS'))
    b.text('A final eighth record returns the protected service result after AP_FINISH. The server grants access only after the client echoes the fresh server challenge. AS and TGS share a connection on TCP 8800. The service uses TCP 8801. See auth_protocols/PROTOCOL.md for every wire field.')
    b.text('The KDC holds a per-user scrypt-derived credential, a TGT wrapping key and a separate service key. The service receives only its own wrapping key. The client derives its credential locally. Random ticket seeds feed HKDF-SHA-256 with the ticket ID, identities and lifetime.')
    b.text('Each sealed record has a new random salt and IV. Its key derivation and authenticated data bind the protocol and message context. Separate direction labels prevent a response from being accepted as a request. Long-term keys never appear as wire fields.')
    b.page('Freshness and duplicate handling','Protocol checks')
    b.text('Even when a tag is correct, the receiver must decide whether the request is current and whether it has already been consumed. Otherwise a repeated valid message can trigger the same action twice.')
    b.grid([['Stage','Checks and retained state'],
        ['AS request','Authenticate the principal and timestamp within ±60 seconds. Reserve the request ID through the timestamp plus skew.'],
        ['TGS request','Verify owner, destination, authenticator and the ten-minute TGT. Reserve ticket and request IDs until expiry plus skew.'],
        ['AP request','Limit the service ticket to five minutes and the TGT expiry. Reserve the service context before returning a challenge.'],
        ['AP finish','Check the challenge on the same connection while the ticket remains valid. Only then send the protected result.']])
    b.h('Local validation')
    b.text('The cache uses a SQLite immediate transaction and a unique primary key. Five concurrent workers attempt the same reservation. Exactly one succeeds. A second process reopened the database, refused the duplicate and logged the denial. The clock test accepted exactly ±60 seconds and rejected ±61 seconds. A service ticket ceased to work at its expiry instant. Context and principal checks also passed.')
    b.text('The runner also authenticates three synthetic accounts over loopback and performs an inter-campus login for staff01. An incorrect credential returns Access denied. These checks are distinct from the unexecuted attacker-node replay comparison.')
    b.h('Remaining exposure')
    b.text('Cache state and active credentials must be retired together after state loss. A compromised clock can undermine freshness. A weak password could permit offline guessing of an observed proof. The lab uses generated secrets, a 64 KiB frame bound and a 10,000-entry cache. The single-threaded service is unsuitable for high concurrency.')
    b.before()
    b.maintenance()
    b.page('Acceptance results, T1 to T7','Measured outcomes')
    b.text('Automated runner on '+DATE+'. The results cover the G03 deployment and isolated certificate tests. Each test ID identifies a text file under evidence/sanitized_logs with commands and output.')
    b.results(['T1','T2','T3','T4','T5','T6','T7'])
    b.h('Interpretation')
    b.text('T5 connects to the genuine HQ portal with two client trust stores. Only the store with the group root can verify the server. DNS redirection was not tested. T6 checks the exact nginx allowlist and two supported TLS versions. This establishes no scan rating.')
    b.text('T7 observes the outbound WAN view of both gateways. The branch receives the original test marker over the final HTTPS path. The earlier HTTP request demonstrates that even the redirect travels in ESP.')
    b.h('Audit trail')
    b.text('The workbook evidence/test_log.xlsx records the expected outcome, actual observation, time, runner name, repeat command and source path. The M3 workbook extracts the first ten rows. PASS applies only to the measured scope.')
    b.page('Acceptance results, T8 to T13','Measured outcomes')
    b.results(['T8','T9','T10','T11','T12a','T12b','T13','M4'])
    b.h('Coverage and exceptions')
    b.text('Of the fourteen acceptance rows, '+summary+'. The M4 rotation check is additional. A partial result leaves an assignment condition open. No unexecuted condition is counted as passing.')
    b.text('T8 covers the loaded peer identities, certificate profiles and revocation. T10 checks each ordered rule and the WAN routing table. T12b covers cache persistence. T13 measures reproduction of the implemented checks only.')
    b.text('The active MITM, weak-protocol, downgrade and scanning exercises and TLS key-log demonstration are absent. This package cannot establish a complete attack-based assessment.',10.5,'SCP-Bold',AMBER)
    b.page('Functional requirements','Specification review')
    b.text('Section 7 of the assignment defines twelve functions. The following checks describe the measured scope. A control can be present while the required adversarial verification is still open.')
    b.grid([['ID','Function','Implementation and evidence'],
        ['FR01','Build the hierarchy','T1 builds independent roots and issuers from empty directories. The signer has no network.'],
        ['FR02','Issue from CSRs','Named OpenSSL profiles, trust path validation and public inventory. T1 and M2_CertProfiles.pdf.'],
        ['FR03','Enforce revocation','T4 and T8 cover nginx denial, signed lists, strongSwan AUTH_FAILED and gateway recovery.'],
        ['FR04','Protect the portal','T6 verifies the canonical HTTP redirect and one-year HSTS. HTTP serves the two public CRLs.'],
        ['FR05','Identify staff','T3 and T4 verify the displayed identity, server log and generic refusal.'],
        ['FR06','Start IKEv2','Startup installs the child SA without manual negotiation. See runtime_review.json and T7.'],
        ['FR07','Restrict transit','T7 records the selectors. T9 and T10 check default drop and matching tunnel policies.'],
        ['FR08','Protect messages','T2 and crypto_cli.txt cover test vectors, binary data, integrity checks and key agreement.'],
        ['FR09','Issue tickets','T11 covers a completed AS, TGS and service exchange with a synthetic staff account.'],
        ['FR10','Confirm session keys','Partial. T11 and T12b cover mutual confirmation, expiry and durable reservations. No live replay comparison.'],
        ['FR11','Rebuild','Partial. The clean run uses a prebuilt image, independent signing state and new networks. See T13.'],
        ['FR12','Separate weak variants','Open. The final runtime excludes attacks/. No deliberately degraded variants are included.']],[49,126,324])
    b.h('Gateway hardening checklist')
    b.grid([['Control','M1 observation','Final observation'],
        ['WAN payload','Readable HTTP request and body.','T7 observed only IKE and ESP on both WAN outputs.'],
        ['Forwarding','Clear routing for the baseline.','Both directions require a matching ESP policy. T9 recorded drops on tunnel loss.'],
        ['Peer trust','No IKE peer authentication.','T8 checked both loaded identities and strict revocation.']],[108,158,233])
    b.page('Security requirements','Specification review')
    b.text('Section 8 includes fourteen security requirements. Evidence names below refer to evidence/sanitized_logs unless a different folder is specified.')
    b.grid([['ID','Coverage','Evidence and outstanding conditions'],
        ['SR01','Reviewed','Library primitives, OS randomness and independent key contexts. T2 and crypto_cli.txt.'],
        ['SR02','Reviewed','CA constraints, encrypted signing keys, leaf profiles and serial inventory. T1, T8 and pki/.'],
        ['SR03','Measured','Signed CRLs, refusal and recovery. T4, T8 and the revocation discussion.'],
        ['SR04','Partial','T5 and T6 confirm chain verification, HSTS and configured suites. Missing testssl.sh assessment.'],
        ['SR05','Measured','T3 and T4 show staff identity, logging and HTTP 403. T6 checks verification depth and CRL path.'],
        ['SR06','Open scenario','T5 checks an empty trust store at the genuine endpoint. No DNS spoof or bypass comparison.'],
        ['SR07','Reviewed','T7, T8 and M4 cover pinned peer names, authenticated IKE, rekey and ESP. See both swanctl.conf files.'],
        ['SR08','Measured','T7, T9, T10 and the checklist verify the egress view, fail-closed behavior and firewall rules. External scan remains open.'],
        ['SR09','Measured','T11 and T12b support the message sequence in auth_protocols/PROTOCOL.md.'],
        ['SR10','Open scenario','No weak protocol or captured-message comparison. Component checks alone cannot close this requirement.'],
        ['SR11','Reviewed','Key modes and local history checked. The separate export checks each cumulative snapshot before tagging.'],
        ['SR12','Partial','The two WAN captures and marker checks are retained. No TLS session-key exercise.'],
        ['SR13','Open scenario','T6 and T7 show the accepted settings. Rejection of weak offers was not exercised.'],
        ['SR14','Partial','The ledger records UTC time, runner, expected and actual results, commands and scope. Missing scenarios have no measured outcome.']],[47,94,358])
    b.h('How to read the two runs')
    b.text('The reference folder retains the initial observations. The main log holds the clean deployment results. Compare rebuild_review.txt with the two T7 traces. Keys and packet digests change on a fresh installation. Matching result categories do not turn a missing exercise into a pass.',10)
    b.team()
    b.page('Rebuild and references','Handover')
    b.h('Fresh isolated Linux host')
    b.text('Use a local Docker engine with Compose override support, Linux XFRM and iptables. Build the Ubuntu image once with network access. The signer runs offline and exits. The six services run on internal bridges. Run these commands from the repository root as the lab administrator.')
    b.code('python3 tools/lab.py config\npython3 tools/lab.py build\npython3 tools/lab.py init\npython3 tools/lab.py up\nbash tests/run_all.sh --maintenance\npython3 tools/lab.py down',10,15)
    b.text('On the original checkout, run python3 tests/rebuild.py while the demo is healthy to run both suites and compare their status rows. The procedure temporarily replaces the six containers and keeps both sets of volumes.',10)
    b.text('The maintenance run revokes and replaces a gateway, stops and restores the branch daemon and rotates the portal. Exit 2 identifies incomplete coverage. The rebuild log records the image ID, recreated networks and observed access. The Windows shortcut in README uses the dedicated SCP-G03-Lab distribution.')
    b.h('Release limits')
    b.text('The course ZIP excludes Git history and private volumes. SCP_G03.bundle contains four local export tags dated 19 December 2026. These snapshots document current work only. Instructor review of the reconstructed lab, repository and late milestones remains open. See docs/M4/Git_Export.md.')
    b.h('Technical references')
    b.text('Course 1305301, project specification v1.0, sections 5–14. RFC 5280 covers certificate paths and CRLs. RFC 8446 and RFC 6797 describe TLS 1.3 and HSTS. RFC 7296 and RFC 4303 cover IKEv2 and ESP. RFC 4120 supplies terminology for the educational protocol. RFC 4231 and RFC 8032 provide the known-answer examples.',10)
    for label,url in [('RFC Editor','https://www.rfc-editor.org/'),('nginx SSL module','https://nginx.org/en/docs/http/ngx_http_ssl_module.html'),('strongSwan swanctl.conf','https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html'),('OpenSSL','https://docs.openssl.org/3.0/man1/openssl-ca/'),('Python cryptography','https://cryptography.io/en/latest/hazmat/primitives/')]:
        b.c.setFillColor(TEAL)
        b.c.setFont('SCP',9)
        b.c.drawString(48,b.y,label+'    '+url)
        b.c.linkURL(url,(48,b.y-2,545,b.y+10))
        b.y-=15
    b.close()
    shutil.copyfile(ROOT/'docs/M4/M4_FinalReport.pdf',ROOT/'docs/FinalReport.pdf')


if __name__=='__main__':
    supplements()
    report()
