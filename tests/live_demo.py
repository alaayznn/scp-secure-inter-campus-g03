"""Run the non-disruptive checks used in the group demonstration."""
import acceptance as lab


def show(label, test):
    print('\n' + label, flush=True)
    lab.trace.clear()
    try:
        result = test()
    finally:
        for line in lab.trace:
            if line and not line.startswith(('$ ', 'OK ')):
                print(line)
    print(result, flush=True)


def main():
    print('G03 | Live lab | ' + lab.stamp(), flush=True)
    lab.wait_sa()
    print(lab.node(lab.BR, 'swanctl', '--list-sas'))
    print('\nM2 | Live staff certificate and signed CRLs', flush=True)
    print(lab.node('client-br', 'openssl', 'verify', '-CAfile', '/run/identity/root.crt',
                   '-untrusted', '/run/identity/issuing.crt', '-crl_check_all',
                   '-CRLfile', '/run/identity/bundle.crl', '-purpose', 'sslclient',
                   '/run/identity/staff01.crt'))
    show('T2 | Cryptographic library checks', lab.crypto)
    show('T3 | Staff identity', lab.staff)
    show('T4 | Missing and revoked certificates (expect two HTTP 403 responses)', lab.denied)
    print('\nT11 | Ticket exchange', flush=True)
    welcome = lab.node('client-br', 'python3', '-m', 'auth_protocols.client')
    print(welcome)
    lab.check('Welcome staff01' in welcome, 'service confirmed staff identity')
    print('Live demonstration completed. See the workbook for full coverage and gaps.')


if __name__ == '__main__':
    main()
