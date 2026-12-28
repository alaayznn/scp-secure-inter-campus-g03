"""Run the non-disruptive checks used in the group demonstration."""
import acceptance as lab


def show(label, test, show_details=True):
    print(f'\n--- {label} ---', flush=True)
    lab.trace.clear()
    try:
        result = test()
    finally:
        if show_details:
            for line in lab.trace:
                if line and not line.startswith(('$ ', 'OK ')):
                    print('  ' + line, flush=True)
    print('[PASS] ' + result, flush=True)


def main():
    print('=' * 68, flush=True)
    print('G03 SECURE INTER-CAMPUS | LIVE DEMONSTRATION', flush=True)
    print('Started: ' + lab.stamp(), flush=True)
    print('=' * 68, flush=True)
    print('\n[1/5] IPsec tunnel and campus traffic selectors', flush=True)
    lab.wait_sa()
    print(lab.node(lab.BR, 'swanctl', '--list-sas'))
    print('\n[2/5] Staff certificate and signed CRLs', flush=True)
    print(lab.node('client-br', 'openssl', 'verify', '-CAfile', '/run/identity/root.crt',
                   '-untrusted', '/run/identity/issuing.crt', '-crl_check_all',
                   '-CRLfile', '/run/identity/bundle.crl', '-purpose', 'sslclient',
                   '/run/identity/staff01.crt'))
    show('[3/5] T2 | Cryptographic checks', lab.crypto)
    show('[4/5] T3 | Staff identity over HTTPS', lab.staff, show_details=False)
    show('T4 | Missing and revoked certificates (both should receive HTTP 403)', lab.denied)
    print('\n[5/5] T11 | Ticket exchange', flush=True)
    welcome = lab.node('client-br', 'python3', '-m', 'auth_protocols.client')
    lab.check('Welcome staff01' in welcome, 'service confirmed staff identity')
    print('[PASS] ' + welcome.strip(), flush=True)
    print('\n' + '=' * 68, flush=True)
    print('DEMO COMPLETE | See the test workbook for full coverage and gaps.', flush=True)
    print('=' * 68, flush=True)


if __name__ == '__main__':
    main()
