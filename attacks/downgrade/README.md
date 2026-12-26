# Negotiation policy

The portal allows only TLS 1.2 with ECDHE-ECDSA and AES-GCM or TLS 1.3 with AES-GCM. T6 confirms TLS 1.2/1.3, attempts TLS 1.0/1.1 and a TLS 1.2 static-RSA non-AEAD suite, and saves a testssl report with no HIGH/CRITICAL findings. The scan uses the fixed in-lab address with DNS disabled. T7 records the negotiated IKE suite. The scan is not a downgrade-through-proxy test and no weak VPN configuration is installed.
