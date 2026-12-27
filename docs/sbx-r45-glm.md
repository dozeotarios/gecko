# Row 45 review (GLM) — verification round 2 of 3, unchanged frozen diff

**VERDICT: PASS — 0 findings (0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT). Clear to build, commit and device-test.**

Scope: the frozen TCC capture fix (`Gecko/classes/ProfileEngine.swift`, `Gecko/kexploit/pe/rc.m`). Read-only; nothing in the repository was edited. Scratch files are in `/tmp/sbxr45glm/`.

## Q1 — Identity and verification

### Identity

| Artifact | sha256 | Result |
|---|---|---|
| Frozen diff `/tmp/sbxfix/r44.diff` | `f6247db0fdc9c0cf…7bbe07a` | matches the notes |
| `Gecko/classes/ProfileEngine.swift` (working tree) | `2e58fdd8490a0a18…bc12675f` | matches the notes |
| `Gecko/kexploit/pe/rc.m` (working tree) | `85d5830450078164…aeb52bf47` | matches the notes |
| `HEAD` | `0a804d6` (`main`) | matches the notes |

- Live `git diff HEAD -- <the two files>` is **byte-for-byte identical** to the frozen diff (44 871 bytes, `cmp` clean).
- Only those two tracked files are modified. Diffstat: 425 insertions, 239 deletions.
- The tree is byte-identical to the one reviewed in R44 (same three hashes), so this round is a re-verification, not a delta review.

### Verification performed (all from scratch on this tree)

1. **Static re-read of the whole TCC path.** `rc_tcc_session_begin` (rc.m:126-232), `rc_tcc_read_remote_file` (rc.m:245-413), `rc_tcc_read_probe` (rc.m:415-618), `rc_tcc_exec_sql` (rc.m:643-829), `rc_tcc_db_snapshot` (rc.m:869-1059), and the Swift capture / reset / restore / verification paths (`tccSnapshotCopy` 4405-4449, `tccOpenSnapshot` 4457-4473, `tccCaptureRowsFromCopy` 4537-4597, `captureAndResetTCC` 4599-4657, `restoreTCC` 4660-4757, `archivedTCCMatchesCurrentState` 6251-6279, preflight validator 6017-6030). No defect found; the per-function reasoning is in the R44 report and still holds line for line.
2. **C harness on the verbatim C function** (`rc_tcc_read_remote_file`, whitespace-checked against the tree): 19 scenarios, every one with the expected `ok` / status / errno / byte count, **0 sanitizer reports** with ASan leak detection on. The HEAD control build leaks in scenarios 0, 2, 3 and 4 (131 072 and 16 777 216 bytes), which shows the harness still detects the leak.
3. **Forced-timeout sweep** (the watchdog fires at every remote-call position in turn): scenario 1 (7 positions), scenarios 8 and 15 — at -O0, -O1 and -O2. **0 remote calls after the timed-out call** in every run, no sanitizer report.
4. **Whole-file compile of `rc.m`** (Objective-C, ARC, iOS 15.0 target, `-Wall -Wextra`): 0 errors, 1 warning — the pre-existing `-Wnontrivial-memaccess` at rc.m:129. The strict list is identical to R43/R44 (13 lines: rc.m:129, 317, 374, 514, 573, 836, 1142 twice, 1225, 1244, 1369, 1900, 1902).
5. **Static analyzer** on the whole file: the tree has only the 2 dead stores (rc.m:393, 401) and, with the security checker, `strcpy`/`strcat` in the uncalled `rc_tcc_delete_clients` (rc.m:839-857). HEAD additionally reports the leak (`rc_head.m:318`) and two "garbage value" branches (`rc_head.m:757`, 758). None of those three are in the tree.
6. **Swift.** `swiftc -parse` on the whole file: 0 errors. The harness that embeds the TCC functions (statement-level slices verified verbatim: 66 lines from the tree, 62 lines from the R41 control) passes **26/26** checks: fresh-rowid restore, duplicates refused, archive validity, exact canonical verification, error propagation.
7. **New this round — WAL replay test** (host SQLite 3.45.1, `/tmp/sbxr45glm/wal/waltest.py`). It copies a database the way `tccSnapshotCopy` does (`TCC.db` + optional `-wal`, never `-shm`) while another connection is mid-transaction with ~4 000 spilled uncommitted frames in the WAL:
   - copy with an uncommitted tail → only the committed rows (3 of 3);
   - copy with a stale `-shm` from the torn era plus a newer WAL → the newer committed rows (5);
   - main file alone after a `TRUNCATE` checkpoint → 5;
   - every copy: `quick_check` = ok, and after close the main file holds exactly the committed rows and the WAL is gone.

   This is direct evidence that the staged-copy design (comment at ProfileEngine.swift:4393-4400) is immune to uncommitted tails and stale indexes.

## Q2 — Findings

**0 findings.** No BLOCKER, MAJOR, MINOR or NIT in the changed lines or anywhere on the TCC path.

INFO only. INFO-1 … INFO-11 are unchanged from the R44 report (`/root/gecko/docs/sbx-r44-glm.md`): the rc.m:129 warning, sign-conversion under `-Wsign-conversion`, the untraced dealloc-driven `destroyRemoteCall`, `objc_precise_lifetime` on two locals, ARC exceptions not enabled in `project.pbxproj`, the dead `rc_tcc_delete_clients`, the two dead stores, `-0.0` in `tccSQLLiteral`, `LIKE` without `ESCAPE`, the unclosed handle on `FAIL read_handle`, and the missing entry check of `*transportHealthy`.

New this round, all optional:

- **INFO-12 — no retry for transient conditions.** An unstable snapshot (`FAIL snapshot unstable`, rc.m:994 / 1025), `SQLITE_BUSY` after the 5 s busy timeout (rc.m:755, 769), or a tccd restart during `rc_tcc_session_begin` all end the step with a failure, and Swift gives up immediately (ProfileEngine.swift:4639-4643, 4749-4753). The refusal is safe (archive written before any destructive step, `lastTCCOperationSucceeded = false`), but a profile switch can fail spuriously under load. A bounded retry (2–3 attempts, short delay) around `tccSnapshotCopy()` / `rc_tcc_exec_sql` would remove it. Pre-existing design, not introduced here.
- **INFO-13 — status masking.** `init_cleanup_rc` (rc.m:451, 891) turns a `SESSION_INIT_FAILED` caused by "reboot before retrying" into `CLEANUP_FAILED` (rc.m:608-610, 1055-1057). The operator log then shows status -12 instead of -4. Identical in HEAD (`rc_head.m:450, 605-606, 839, 940-941`); diagnostic only.
- **INFO-14 — tccd connection left open by a watchdog abort mid-script.** If `sqlite3_exec` exceeds its 10 s watchdog (rc.m:769-772), no `sqlite3_close_v2` runs, so the transient connection — and possibly its `BEGIN IMMEDIATE` lock — stays open inside tccd until tccd exits. Swift only kills tccd after a *successful* exec (ProfileEngine.swift:4646-4647, 4756-4757), not after a transport failure. Practically unreachable for TCC-sized scripts (milliseconds), but killing tccd on a transport-class failure would make the failure path self-cleaning.

## Q3 — Verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT. Clear to build, commit and device-test.**

- The live diff is byte-identical to the frozen diff and to the R44 tree; every property claimed in R41–R44 (no leak, transport guards, fresh-rowid restore, exact verification, archive-before-reset) was re-derived and re-executed here and still holds.
- The three new INFO items are robustness/diagnostic suggestions for a later change; none blocks this one.
