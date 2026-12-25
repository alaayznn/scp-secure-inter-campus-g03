"""Offline review of the G03 public evidence. Requires Python and cryptography >=42."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT/'evidence/sanitized_logs'
PKI = ROOT/'pki'


def verify(value, message):
    if not value:
        raise ValueError(message)


def profiles():
    names = ['root','issuing','portal','portal-next','gw-hq','gw-branch','staff01','staff02','staff03']
    certs = {n:x509.load_pem_x509_certificate((PKI/'public'/(n+'.cert.pem')).read_bytes()) for n in names}
    rows = {cells[0]:cells for row in (PKI/'certs_inventory.md').read_text().splitlines()[4:]
            if (cells:=[s.strip() for s in row.strip('|').split('|')])}
    verify(set(rows)==set(names) and len({c.serial_number for c in certs.values()})==9,'inventory and unique serials')
    for n,cert in certs.items():
        issuer = certs['root' if n in ('root','issuing') else 'issuing']
        cert.verify_directly_issued_by(issuer)
        attr = cert.extensions.get_extension_for_class
        ca = attr(x509.BasicConstraints)
        ku = attr(x509.KeyUsage)
        is_ca = n in ('root','issuing')
        verify(ca.critical and ca.value.ca==is_ca and ca.value.path_length=={'root':1,'issuing':0}.get(n),n+' constraints')
        verify(ku.critical and ku.value.key_cert_sign==ku.value.crl_sign==is_ca and ku.value.digital_signature!=is_ca,n+' usage')
        verify(cert.public_key().curve.name==('secp384r1' if is_ca else 'secp256r1'),n+' curve')
        days = {'root':1825,'issuing':730}.get(n,365)
        verify(cert.not_valid_after_utc-cert.not_valid_before_utc==timedelta(days=days),n+' validity')
        verify(int(rows[n][1],16)==cert.serial_number and rows[n][-1]==('revoked' if n=='staff03' else 'valid'),n+' state')
        if not is_ca:
            if n.startswith('gw-'):
                usage = ObjectIdentifier('1.3.6.1.5.5.7.3.17')
                san = {n+'.g03.scp.lab','172.16.3.10' if n=='gw-hq' else '172.16.3.20'}
            elif n.startswith('staff'):
                usage = ExtendedKeyUsageOID.CLIENT_AUTH
                san = {n+'@g03.scp.lab'}
            else:
                usage = ExtendedKeyUsageOID.SERVER_AUTH
                san = {'portal.g03.scp.lab','pki.g03.scp.lab'}
            verify(list(attr(x509.ExtendedKeyUsage).value)==[usage],n+' EKU')
            verify({str(entry.value) for entry in attr(x509.SubjectAlternativeName).value}==san,n+' SAN')
    for name,days in [('root',30),('issuing',1)]:
        crl = x509.load_der_x509_crl((PKI/'crl'/(name+'.crl')).read_bytes())
        verify(crl.is_signature_valid(certs[name].public_key()) and crl.issuer==certs[name].subject,'CRL signature')
        verify(crl.next_update_utc-crl.last_update_utc==timedelta(days=days),'CRL validity window')
        expected = {certs['staff03'].serial_number} if name=='issuing' else set()
        verify({entry.serial_number for entry in crl}==expected,'revoked set')
    print('PASS  Nine signed public profiles and two signed CRL snapshots. Historical validity periods only.')


def evidence():
    expected = ['T'+str(n) for n in range(1,12)]+['T12a','T12b','T13','M4']
    results = []
    for folder,pcap in [(LOG/'reference',LOG/'reference'), (LOG,ROOT/'evidence/pcaps')]:
        rows = json.loads((folder/'results.json').read_text())
        verify([row['id'] for row in rows]==expected,'index order')
        for r in rows:
            file = folder/Path(r['evidence']).name
            text = file.read_text()
            verify(text.startswith(r['date']) and r['actual'] in text and r['tester'] and r['expected'],file.name)
            verify(r['status'] in ('PASS','PARTIAL','NOT RUN') and (r['status']=='PASS' or r['note']),r['id'])
        digest = sha256((pcap/'M3_tunnel_wan.pcap').read_bytes()).hexdigest()
        verify(digest in (folder/'T7.txt').read_text(),'T7 integrity')
        results.append(([r['status'] for r in rows],digest))
    verify(results[0][0]==results[1][0] and results[0][1]!=results[1][1],'independent run comparison')
    verify('OK original demo root restored' in (LOG/'rebuild_review.txt').read_text(),'restore record')
    verify((ROOT/'docs/FinalReport.pdf').read_bytes()==(ROOT/'docs/M4/M4_FinalReport.pdf').read_bytes(),'report copies')
    print('PASS  Two independent captures, 30 evidence records and matching report copies.')
    for status in ('PARTIAL','NOT RUN'):
        print(status, ', '.join(r['id'] for r in rows if r['status']==status))


if __name__=='__main__':
    print(datetime.now(timezone.utc).isoformat(),'G03 offline check | python3 tools/verify_snapshot.py')
    profiles()
    evidence()
