# Evidence guide

M1 records the original six-node clear HTTP observation. M3 records a separate deployment. The original lab and its evidence are retained. The final overlay uses new certificates on each clean installation.

The unified JSON index points to dated command traces. M3_SecurityTests.xlsx and test_log.xlsx are snapshots of that index. T1 creates a disposable PKI for two clean builds. The retained public certificate profiles come from the separate Windows loopback exercise documented in M2_local.txt. The live tunnel uses independent Linux volumes. Serial numbers differ by design. CRLs are time-bound evidence. Do not deploy archived CRLs.

PASS covers the described check. PARTIAL and NOT RUN leave assignment items open. FAIL means a checked expectation failed. No credential files or TLS traffic keys belong here.

The [rebuild comparison](sanitized_logs/rebuild_review.txt) ties the [original run](sanitized_logs/reference/results.json) to the [clean run](sanitized_logs/results.json). In the original run snapshot, resolve each evidence path by taking its file name under `sanitized_logs/reference/`. Each T7 log contains the SHA-256 of its own capture. The clean run uses the main pcaps folder. The older rebuild.txt is the preceding installation record.

The [initial T8 diagnostic](sanitized_logs/T8_restart_initial.txt) showed a stale charon PID file during a container restart. The gateway now checks for a running daemon before clearing its old PID file and starts with a fresh log. T8 waits for both the revocation reason and AUTH_FAILED and verifies recovery. The original failed attempt is retained for diagnosis.

The first clean startup also exposed a readiness race. Container health can precede installation of the child SA. Compose now starts the branch after HQ is healthy. The runtime check waits separately for the installed tunnel and both traffic selectors. The review uses the shipped Linux image, independent credentials and new bridges on the same host.

Run `python3 tools/verify_snapshot.py` with cryptography 42 or newer to check the dated public certificate profiles, signed CRLs, both capture digests, evidence records and report copies offline. This verifies the retained snapshot and reports its open items. It makes no assertion about current CRL freshness.

[Runtime review](sanitized_logs/runtime_review.json) records the six roles, internal networks, key file permissions and tunnel status. Forwarding is enabled inside the two gateways only. Run `python3 tests/runtime_review.py` on the active lab to repeat it. [CLI checks](sanitized_logs/crypto_cli.txt) cover binary data, key agreement and authenticated decryption failures.

The current acceptance run is indexed in [results.json](sanitized_logs/results.json). T5 and T8 retain focused traces. T6 saves dated testssl JSON and console reports. T12a/T12b replay the same captured frame against a test-only weak loopback fixture and the production exchange. [T13 clean-rebuild evidence](sanitized_logs/T13_clean_rebuild.json) records the rebuilt image, six container IDs and fresh identity-volume prefix; the case also checks the full matrix and all reachable history.

## M2 demonstration

[M2_Demo.mp4](../docs/M2/M2_Demo.mp4) presents selected lines of [the 19 December run](sanitized_logs/M2_demo.txt) at a slower reading pace. It is a silent rendering of the logged checks. The isolated PKI test and live campus test use different keys. Times shown are the UTC start of each check. The recording helper was moved from tmp to tools. On a healthy lab use `python3 tools/m2_record.py` to run the same functions and save M2_demo_repeat.txt without overwriting the original.
