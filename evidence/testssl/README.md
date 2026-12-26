# T6 testssl evidence

The dated JSON report and console output record a scan of `portal.g03.scp.lab:443` at the fixed in-lab address `10.3.1.10`. DNS was disabled. The scan used `/usr/bin/openssl` from the client container; no external resolver or host was contacted. It reported no HIGH or CRITICAL findings. The runner also tested TLS 1.0, TLS 1.1, a TLS 1.2 static-RSA non-AEAD suite, and successful TLS 1.2/1.3 requests.

This report does not substitute for an active downgrade-through-proxy scenario. See the T6 status in the review deliverable.
