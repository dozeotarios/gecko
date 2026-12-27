# Row 46 review (GLM) — verification round 3 of 3, unchanged frozen diff

**VERDICT: PASS — 0 findings (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT). Clear to build, commit and device-test.**

Scope: the frozen TCC capture fix (`Gecko/classes/ProfileEngine.swift`, `Gecko/kexploit/pe/rc.m`). Read-only; no repository file was edited. Scratch files are in `/tmp/sbxr46glm/`.

## Q1 — Identity and verification

### Identity

| Artifact | sha256 | Result |
|---|---|---|
| Frozen diff `/tmp/sbxfix/r44.diff` | `f6247db0fdc9c0cf…7bbe07a` | matches the notes |
| `Gecko/classes/ProfileEngine.swift` (working tree) | `2e58fdd8490a0a18…bc12675f` | matches the notes |
| `Gecko/kexploit/pe/rc.m` (working tree) | `85d5830450078164…aeb52bf47` | matches the notes |
| `HEAD` | `0a804d6` (`main`) | matches the notes |

- Live `git diff HEAD -- <the two files>` is **byte-for-byte identical** to the frozen diff (44 871 bytes, `cmp` clean).
- Only those two tracked files are modified (425 insertions, 239 deletions).
- Same three hashes as R44 and R45, so the tree under review is unchanged.

### Verification performed from scratch on this tree

1. **Static re-read of the whole TCC path.** `rc_tcc_session_begin` (rc.m:126-232), `rc_tcc_read_remote_file` (rc.m:245-413), `rc_tcc_read_probe` (rc.m:415-618), `rc_tcc_exec_sql` (rc.m:643-829), `rc_tcc_db_snapshot` (rc.m:869-1059), and the Swift capture / reset / restore / verification paths (ProfileEngine.swift:4405-4774, 6251-6279, 6017-6030) plus the call sites (6601-6608, 6826-6830, 7439-7443, 7563-7571). No defect found.
2. **Three angles not covered by R44/R45, checked this round:**
   - **Type fidelity through archive → SQL literal → SQLite.** Every value is stored with a type tag (`$geckoSQLiteType`, ProfileEngine.swift:1712-1751), and the literal builder honours it (ProfileEngine.swift:4478-4512): blob → `x'…'`, text with embedded NUL → `CAST(x'…' AS TEXT)`, `Int64.min` → `(-9223372036854775807-1)`, NaN → `NULL` (what SQLite itself stores), ±Inf → `9e999`. A `csreq` blob therefore comes back as a BLOB, and the canonical comparison (ProfileEngine.swift:2696-2710) keeps blob and text distinct, so a mistyped restore could not verify. Float round trip: 19/20 bit-exact, the 20th is NaN → NULL by design.
   - **Fresh / short main file.** A main image shorter than 16 bytes is refused with `HEADER_MISMATCH` (rc.m:934-939). Tested on host SQLite 3.45.1: setting `journal_mode=WAL` on a brand-new file writes page 1 immediately (main file 4096 bytes before any WAL exists), so a WAL-mode database never has a 0-byte main file with content in the WAL. The refusal cannot reject a valid database.
   - **Failed reset followed by restore.** `applyProfile` runs the restore half even when the nuke half reported an error (ProfileEngine.swift:7439-7443 → 7563-7568). With the real `access` schema the leftover rows collide on the natural primary key, the script fails, nothing is added and the switch reports "TCC restore incomplete" — fail-closed. Covered by the harness check "app row already live → script fails on the natural PRIMARY KEY, nothing added".
3. **C harness on the verbatim C function** (`rc_tcc_read_remote_file`, whitespace-checked against the tree): 19 scenarios, 0 mismatches against the expected `ok` / status / errno table, **0 sanitizer reports** with ASan leak detection on. The HEAD control leaks in scenarios 0, 2, 3 and 4 (131 072 and 16 777 216 bytes), so the harness still detects the leak.
4. **Forced-timeout sweep** (watchdog fired at every remote-call position): scenario 1 at -O0/-O1/-O2, scenarios 8 and 15 at -O1 → **0 remote calls after the timed-out call**, no sanitizer report.
5. **Whole-file compile of `rc.m`** (Objective-C, ARC, iOS 15.0 target, `-Wall -Wextra`): 0 errors, 1 warning — the pre-existing `-Wnontrivial-memaccess` at rc.m:129; `-O0` object 105 584 bytes. Strict list identical to R43–R45 (13 lines).
6. **Static analyzer:** tree has only the 2 dead stores (rc.m:393, 401) and, with the security checker, `strcpy`/`strcat` in the uncalled `rc_tcc_delete_clients` (rc.m:839-857). HEAD additionally has the leak (`rc_head.m:318`) and two garbage-value branches (`rc_head.m:757`, 758); none in the tree.
7. **Swift.** `swiftc -parse` on the whole file: 0 errors. Harness with the TCC functions embedded (statement-level slices verbatim: 66 lines from the tree, 62 lines from the R41 control): **26/26** checks — fresh-rowid restore, duplicates refused, archive validity, blob/NULL/quote/NUL-text round trip, exact canonical verification, PK collision fail-closed, error propagation.

## Q2 — Findings

**0 findings.** No BLOCKER, MAJOR, MINOR or NIT in the changed lines or anywhere on the TCC path.

INFO only, all unchanged from the R45 report (`/root/gecko/docs/sbx-r45-glm.md`, INFO-1 … INFO-14) and none in the changed lines: the rc.m:129 warning, sign-conversion, untraced dealloc-driven destroy, `objc_precise_lifetime`, ARC exceptions in `project.pbxproj`, dead `rc_tcc_delete_clients`, dead stores, `-0.0`, `LIKE` without `ESCAPE`, unclosed handle on `FAIL read_handle`, entry check of `*transportHealthy`, no retry for transient conditions, status masking by `init_cleanup_rc`, and the connection left open if `sqlite3_exec` hits its watchdog. Nothing new this round.

## Q3 — Verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT. Clear to build, commit and device-test.**

- The live diff is byte-identical to the frozen diff; every property from R41–R45 was re-derived and re-executed here, and three further angles (type fidelity, short main file, failed-reset-then-restore) were added and are clean.
- Three consecutive independent rounds (R44, R45, R46) on this frozen tree with zero findings.
