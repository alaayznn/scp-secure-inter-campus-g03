# Secure Inter-Campus Communication Network

Al al-Bayt University · Secure Communication Protocols 1305301 · Group 03 · 2026/27

The six-node lab uses two internal LANs and an isolated WAN. An offline OpenSSL hierarchy issues certificates. nginx provides a public HTTPS portal and a staff area. strongSwan carries campus traffic over certificate-authenticated IKEv2/IPsec. A separate Python ticket protocol authenticates staff to the service.

**Assessment status** The [test log](evidence/test_log.xlsx) and [report](docs/M4/M4_FinalReport.pdf) distinguish measured results from open requirements. The separate local Git export labels four cumulative snapshots assembled on 19 December 2026. No earlier milestone submission or remote publication is claimed. The staff identities are synthetic. Do not publish this archive to a public repository with personal identifiers.

See the [67-second M2 demonstration](docs/M2/M2_Demo.mp4), [recorded output](evidence/sanitized_logs/M2_demo.txt) and [local Git export guide](docs/M4/Git_Export.md). The video presents excerpts from an automated run. It has no audio.

## تشغيل سريع على الجهاز الحالي

يتضمن [دليل المناقشة](docs/M4/Demo_AR.md) شرح المخرجات وأماكن الأدلة وأسئلة للتدريب. تعرض [مراجعة متطلبات التسليم](docs/M4/Review_AR.md) التغطية والنواقص حسب تعليمات المساق.

اضغطي مرتين على `Demo-G03.cmd` من مجلد المشروع الأصلي على هذا الجهاز لعرض النفق وتجربة الدخول. يستخدم العرض التوزيع المستقل SCP-G03-Lab ويحدّث قوائم الإلغاء ويعيد تشغيل بوابتي الشبكة وخادم الويب. لا يعتمد على Docker Desktop. يمكنك أيضًا تشغيل الأمرين التاليين من مجلد المشروع في PowerShell.

~~~powershell
wsl.exe -d SCP-G03-Lab -u root -- bash tools/start_engine.sh
wsl.exe -d SCP-G03-Lab -u root -- bash tools/demo.sh
~~~

النتيجة المتوقعة هي ظهور ESTABLISHED وINSTALLED ثم CN=staff01 وWelcome staff01. لتشغيل فحوص الصيانة الكاملة استخدمي الأمر أدناه. الفحص يجدد شهادات مختبرية ويقطع اتصال المختبر مؤقتًا ويستبدل أدلة الفحص السابقة. احتفظي بالنسخة المضغوطة قبل تكراره.

~~~powershell
wsl.exe -d SCP-G03-Lab -u root -- bash tests/run_all.sh --maintenance
~~~

التوزيع المحلي مسجّل داخل tmp/scp-wsl. لا تحذفي مجلد tmp أثناء استخدامه. القرص الافتراضي وأدوات العمل المؤقتة خارج الأرشيف. لإيقاف الحاويات مع الاحتفاظ بمفاتيحها استخدمي الأمر التالي.

~~~powershell
wsl.exe -d SCP-G03-Lab -u root -- python3 tools/lab.py down
~~~

## Team plan

| Member | Student ID | Proposed technical responsibility |
|---|---|---|
| الاء يزن احمد الزعبي | 2350906014 | Network integration, IPsec, firewall and rebuild |
| ريتاج ثائر محمود صافي | 2300906130 | PKI, TLS, staff access and revocation |
| ليان احمد عبدالله البرماوي | 2300906016 | Crypto tool, ticket authentication and evidence review |

The [allocation](contribution/individual_contributions.pdf) describes planned responsibilities. Automated work is recorded separately from student contributions.

## Fresh Linux installation

Use an isolated Linux VM with Docker Engine, Compose supporting !override (2.24.4 or newer), iptables, Linux XFRM with ESP and xt_policy, Git and Python 3.12. Run the commands from a trusted checkout as an administrator of that VM. Use a local Docker engine, no other lab with the same subnet or project names, and a writable directory for results. The original lab image needs network access for its first build. The six running roles use internal bridges without host ports. On a clean VM with normal Docker networking use the following order.

~~~bash
docker version
docker compose version
python3 tools/lab.py config
python3 tools/lab.py build
python3 tools/lab.py init
python3 tools/lab.py up
python3 tools/lab.py ps
bash tests/run_all.sh --maintenance
~~~

The supplied Windows environment has Ubuntu 24.04 in its own WSL2 distribution with Docker Engine 29.1.3, Compose 2.40.3 and an existing image. Its daemon uses --bridge=none. To rebuild only the image on that isolated build host use `docker build --network host -t scp-g03-lab:ubuntu24.04-m1 lab/docker`. No service runs with host networking. The repository includes the baseline Dockerfile and no cached image or virtual machine disk.

Use init **once per fresh set of volumes**. It signs on a network-disabled helper, issues all eight credentials, revokes staff03 and provisions role-specific volumes. It rejects existing signing state. A separate offline volume holds generated CA unlock values. The overlay mounts source directories read-only and attaches only each role's identity volume. No service mounts either CA volume, .git, tmp, a Docker socket or a host trust store. The host administrator is trusted. Cache databases persist in KDC and service volumes.

The runtime overlay is generated at tmp/final.yml from lab/docker-compose.yml and lab/.env.example. It uses the baseline project name scp-g03-m1 for compatibility with the original bridge helper. It replaces the baseline entry point and mounts without changing lab/. The host helper permits only lab-address transit on the same project bridge. Use `python3 tools/lab.py down` to remove the project rules and containers. It retains Docker volumes. The historical baseline entry point rejects final VPN files. Use the retained M1 evidence to inspect the original run.

## Demonstration and lifecycle

On a running Linux lab, refresh before the 24-hour issuing CRL expires. A refresh signs both lists and restarts the web server and gateways, briefly interrupting the lab. Run `bash tools/demo.sh` after a restart or on a later day to start the services, refresh and check both logins. To inspect a running lab without rotation use the following commands.

~~~bash
docker exec scp-g03-m1-gw-branch-1 swanctl --list-sas
docker exec scp-g03-m1-client-br-1 curl --cacert /run/identity/root.crt https://portal.g03.scp.lab/
docker exec scp-g03-m1-client-br-1 curl --cacert /run/identity/root.crt --cert /run/identity/staff01.crt --key /run/identity/staff01.key https://portal.g03.scp.lab/staff/
docker exec scp-g03-m1-client-br-1 python3 -m auth_protocols.client staff01
~~~

HTTP 80 redirects to HTTPS 443 except for the pki.g03.scp.lab CRL distribution point. The WAN carries UDP 500/4500 and ESP. TGS and AS share TCP 8800. AP uses TCP 8801. The campus routes use MTU 1380 to fit the tunnel overhead. See [protocol notation](auth_protocols/PROTOCOL.md).

The standalone CA scripts use SCP_CA for an empty directory outside the repository and SCP_PUBLIC for a separate export directory. Set SCP_UNLOCK to a third protected directory. On Linux, run `bash pki/build_pki.sh --defer`, then `bash pki/revoke.sh staff03` and `bash pki/issue.sh portal portal-next`. Standalone commands only manage that hierarchy. For the live lab use `python3 tools/lab.py refresh` or `python3 tools/lab.py rotate`. The latter replaces the portal key and certificate and reloads nginx. During the maintenance test a revoked test gateway is automatically replaced. If interrupted after revocation, run `python3 tools/lab.py replace-gateway` on that same installation. Archived public profiles were exported from a separate loopback test. Their CRLs are dated evidence, never runtime inputs.

## Cryptographic tool

Use Python 3.12 and cryptography 41 or newer from the lab image. All operands are binary file paths. Keep generated files outside Git. Output files must be new. Verification exits nonzero on any error. ECDH requires a separately authenticated peer public key. The tool makes no identity claim from key agreement alone.

~~~bash
tool=$PWD/crypto/scpcrypt.py
python3 -m unittest discover -s crypto/tests -v
python3 -m unittest discover -s tests -v
cd "$(mktemp -d)"
printf 'G03 lab message' > message
python3 "$tool" generate ed25519 signing.key
python3 "$tool" sign signing.key message signature
python3 "$tool" verify signing.key.pub message signature
python3 "$tool" generate hmac mac.key
python3 "$tool" mac mac.key message tag
python3 "$tool" check-mac mac.key message tag
python3 "$tool" generate aes file.key
python3 "$tool" encrypt file.key message sealed --aad campus
python3 "$tool" decrypt file.key sealed opened --aad campus
cmp message opened
python3 "$tool" generate x25519 a.key
python3 "$tool" generate x25519 b.key
python3 "$tool" ecdh a.key b.key.pub a-shared.key
python3 "$tool" ecdh b.key a.key.pub b-shared.key
cmp a-shared.key b-shared.key
~~~

## Test and evidence contract

The runner checks T1 through T13 including T12a and T12b. Exit 0 means full coverage, 1 a failed check and 2 incomplete coverage with no failing executed check. Without --maintenance it still tests tunnel loss and IKE rekey. It skips gateway replacement and portal rotation. T7 replaces the measured capture only after verifying packet types, addresses, directions and plaintext absence. The retained T7 trace contains the filter, frames and SHA-256. T9 deliberately stops only the lab branch daemon and recovers it. The runner writes [results.json](evidence/sanitized_logs/results.json) and one trace per case. Workbooks and PDFs are dated snapshots. Regenerate PDF snapshots with `python tools/build_final.py` using reportlab, pypdf and Arial or SCP_FONT and SCP_FONT_BOLD. The M1 sources and generator remain in docs/M1/source and tools/build_docs.py.

The full Git scan needs the original Git checkout. The portable archive omits .git and the unrelated coursework directories. Run `python3 tools/scan_secrets.py --check-only` before a release. This heuristic cannot guarantee absence of every credential.

### Reproducing the clean deployment check

From a healthy default demo in the original, non-shallow Git checkout, run `python3 tests/rebuild.py` inside the isolated Linux environment. Allow several minutes and exclusive use of the lab. Save any prior results first. This command runs the maintenance suite, retains the reference traces, checks Git history, and temporarily takes down only this project. It creates new networks, containers and isolated named volumes with a new CA using the existing Ubuntu lab image. It runs the maintenance suite again and compares the result categories and capture data. It restores the demo volumes and verifies the original root fingerprint. Both sets of volumes stay on the local Docker host. An exit of 2 records incomplete assignment coverage even if all implemented checks reproduce. See [the two-run log](evidence/sanitized_logs/rebuild_review.txt). Re-running the standalone suite replaces the main snapshots without refreshing the comparison.

## Scope and submission

The lab replacement was created locally because no official Starter Kit was available. Instructor acceptance of that replacement and of the previously public repository is unconfirmed. No remote push, visibility change, backdated release or teammate authorship is assumed. The original deadlines were 6 November, 20 November, 11 December and 25 December 2026. No extension is assumed.

The deployed services do not include intentionally weakened behavior or traffic-key extraction. Test-only simulations cover portal identity substitution (T5), TLS policy (T6), Rogue-CA gateway authentication (T8), bounded in-lab TCP exposure (T10), and replay against a temporary loopback weak fixture and the hardened exchange (T12a/T12b). T13 verifies the clean image and fresh identity volumes, runs the complete matrix, and checks reachable Git history. No scan targets a host outside the isolated G03 lab. See [evidence](evidence/README.md) and the [safety scope](attacks/README_SAFETY.md).
