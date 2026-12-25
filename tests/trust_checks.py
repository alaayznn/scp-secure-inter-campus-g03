"""Defensive checks on the real G03 portal and public certificates only."""
import ipaddress
import socket
import ssl
import sys
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

D = Path('/run/identity')
HOST = 'portal.g03.scp.lab'


def verify(ok, message):
    if not ok:
        raise RuntimeError(message)
    print('OK', message)


def tls():
    # Both clients contact the same genuine portal and always verify its name.
    def connect(context):
        verify(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
               'Server certificate and hostname verification required')
        with socket.create_connection((HOST, 443), timeout=6) as raw:
            verify(raw.getpeername()[0] == '10.3.1.10', 'Expected HQ endpoint')
            with context.wrap_socket(raw, server_hostname=HOST) as conn:
                return conn.version(), conn.cipher()[0], conn.getpeercert()

    try:
        connect(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    except ssl.SSLCertVerificationError as error:
        verify(error.verify_code in (19, 20, 21), 'Empty client trust store refused the genuine portal, error '+str(error.verify_code))
    else:
        raise RuntimeError('Unexpected trust anchor')

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(D/'root.crt'))
    ctx.load_verify_locations(cafile=str(D/'bundle.crl'))
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    for version, name, suites in [
        (ssl.TLSVersion.TLSv1_2, 'TLSv1.2', {'ECDHE-ECDSA-AES128-GCM-SHA256','ECDHE-ECDSA-AES256-GCM-SHA384'}),
        (ssl.TLSVersion.TLSv1_3, 'TLSv1.3', {'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384'})]:
        ctx.minimum_version = ctx.maximum_version = version
        negotiated, suite, cert = connect(ctx)
        verify(negotiated == name and suite in suites, name+' '+suite+' with signed CRLs and only the G03 root')
        verify(set(cert['subjectAltName']) == {('DNS', HOST), ('DNS','pki.g03.scp.lab')}, 'Exact portal and CRL SANs')
        print('Portal serial', cert['serialNumber'])


def profile(role):
    cert = x509.load_pem_x509_certificate((D/(role+'.crt')).read_bytes())
    fields = cert.extensions.get_extension_for_class
    san = fields(x509.SubjectAlternativeName).value
    eku = fields(x509.ExtendedKeyUsage).value
    verify(not fields(x509.BasicConstraints).value.ca and fields(x509.KeyUsage).value.digital_signature,
           role+' is a signing leaf')
    if role == 'staff01':
        verify(list(san) == [x509.RFC822Name('staff01@g03.scp.lab')] and
               list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH], 'Staff profile has only email SAN and clientAuth')
    else:
        address = {'gw-hq':'172.16.3.10','gw-branch':'172.16.3.20'}[role]
        verify(set(san) == {x509.DNSName(role+'.g03.scp.lab'),x509.IPAddress(ipaddress.ip_address(address))} and
               list(eku) == [ObjectIdentifier('1.3.6.1.5.5.7.3.17')], role+' has exact DNS and IP SANs and IKE EKU')


if __name__ == '__main__':
    if sys.argv[1] == 'tls':
        tls()
    else:
        profile(sys.argv[1])
