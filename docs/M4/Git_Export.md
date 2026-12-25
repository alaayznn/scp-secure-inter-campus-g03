# Group 03 local Git export

The companion file SCP_G03.bundle is a self-contained Git repository export created on 19 December 2026. The source for these snapshots is the reviewed course package. The export has no GitHub connection. It excludes the original repository history, unrelated coursework, personal history of the former roster, secret volumes and machine-specific WSL data. The original checkout remains the source for the historical T13 scan.

The automated assembler used the actual local clock for every commit and annotated tag. The four snapshots group current artifacts by milestone. Their dates do not establish an on-time submission, an earlier system state or independent work by a student. The earlier dates inside the evidence are dates of tests. The export is intended for private course review.

| Local tag | Cumulative scope |
|---|---|
| M1 | Updated roster, design documents, baseline network definition and retained M1 evidence |
| M2 | Public PKI profiles, signing scripts, crypto tests, HTTPS portal, isolated portal exercise and the narrated-by-text demonstration with its log |
| M3 | Integrated lab overlay, IPsec, ticket protocol, firewall, automated checks and M3 comparison |
| FINAL | Complete available package, M4 report, unified log, contributions and explicit outstanding requirements |

M1 through M3 are artifact snapshots. For the integrated demonstration and rebuild, use FINAL. A pre-tag check covers the exported paths and contents at each step. The companion verification record identifies the commits, dates, per-tag checks and restoration result. The ZIP manifest covers the project files. The Git export contains the same payload, excluding the generated SHA256SUMS list. Windows text files can differ in line endings.

## Restore in a new directory

Place the bundle in a workspace with enough disk space and run the following commands from its parent. The destination must be unused. This restores the files locally without GitHub or credentials.

~~~bash
git clone SCP_G03.bundle g03-review
cd g03-review
git fsck --full
git tag -n
git log --oneline --decorate
git switch --detach FINAL
python3 tools/verify_snapshot.py
~~~

The last step needs Python with cryptography 42 or newer. The original Git checkout and the export have different histories. A history check on the export will count only its four commits. Keep the bundle and the ZIP private because both include student names and university numbers.

## Submission status

The instructor must approve the documented local Git option and the replacement baseline. No remote upload or submission is recorded. FINAL marks the available review snapshot. It does not certify complete acceptance. See [the assessment review](Review_AR.md) and [the acceptance ledger](../../evidence/test_log.xlsx).
