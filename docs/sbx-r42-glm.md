# sbx row 42 — GLM review (read-only, verification round 3 of 3)

**VERDICT: PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT (+ 6 INFO: 5 carried, 1 on the notes' wording).**

## Identity

- Frozen set matches the notes: `r42.diff` sha256 `896aae01…b07d`; `ProfileEngine.swift` `2e58fdd8490a0a18…` and `pe/rc.m` `9035cac0139d7601…` (first 16 hex; the full values match the notes); HEAD `0a804d6`.
- The live `git diff HEAD` for the two files equals `r42.diff` with CR ignored.
- Against the R41 state, `rc.m` changed only inside `rc_tcc_read_remote_file`. `ProfileEngine.swift` changed in 5 hunks and nothing else: 2692-2711, 4727-4732, 4735, 4762, 6267.

## Q1 — verification of the two R41 MINOR fixes

**MINOR-1, `rc_tcc_read_remote_file` (rc.m:245-413): fixed, no leak on any path.**
- `data` is now the single owner until success. The failure tail frees it and clears the caller's pointers: rc.m:404-410. The hand-over happens only when `ok`: rc.m:411.
- Function text compiled as C on the host under ASan with leak detection. Verbatim check passed: the function is one contiguous block with whitespace ignored; only the 11 property reads and 2 keyword-argument messages were rewritten to C calls.
- The 8 R41 scenarios: no sanitizer report in any; result lines are byte-identical to the R41 fix-B reference.
- 10 further scenarios, all clean and as expected:
  - growth: two chunks (69632 B), exact 128 KiB fill, 256 chunks (16 MiB exactly), 257th chunk refused by the cap;
  - allocation failure: `realloc` failure at first growth, local `malloc` failure, remote `malloc` failure for the path and for the read buffer;
  - transport death after a good read: at `close` and at the remote `free`. `data` is NULL and `transportHealthy` is false.
- Whole `rc.m` as Objective-C under ARC for `arm64-apple-ios15.0`, `-Wall -Wextra`, at `-O0` and `-O2`: object built, one diagnostic, rc.m:129 `-Wnontrivial-memaccess` (INFO-1, pre-existing).

**MINOR-2, `restoreTCC` rowid pin (ProfileEngine.swift): fixed at both sites.**
- Insert without rowid: the column list drops `_table`, `_rowid` and `rowid` (ProfileEngine.swift:4722), and `values` starts empty (ProfileEngine.swift:4735). The statement is `INSERT INTO "table" (cols) VALUES (…)` (ProfileEngine.swift:4743).
- `canonicalTCCRow` (ProfileEngine.swift:2696-2710) skips `_rowid` and `rowid` (2699-2701), keeps `_table`, and encodes values with `normalizedArchivedSQLiteValue`. An undecodable value returns nil.
- Both exact-TCC sites use it: restore verification (ProfileEngine.swift:4762) and the final post-identity check `archivedTCCMatchesCurrentState` (ProfileEngine.swift:6267, function 6251-6279). In R41 both called `canonicalKeychainRow`, which keeps `_rowid`.
- `canonicalKeychainRow` (ProfileEngine.swift:2679-2690) and the keychain path are untouched: the keychain restores still pin rowids (2819, 2920, 3042) and still compare them (`keychainRowsMatchExactly`, 2712-2729).
- Schema and columns: the live column sets come from the snapshot copy (ProfileEngine.swift:4683-4709); a row with an unknown column refuses the restore (4723-4726); a column without a literal refuses it (4737-4741).
- Transaction and execution are unchanged: one `BEGIN IMMEDIATE … COMMIT` script (4710-4747), `rc_tcc_exec_sql` result checked (4748-4753), verification against a fresh capture (4756-4777).
- Callers are consistent with the new semantics: `tccOK` compares counts, not rowids (ProfileEngine.swift:7563-7571); the final check at 7709-7721. The identity validator (6017-6027) still requires `_table`, `_rowid` and uniqueness in the archive, which is about archive integrity only.

**Evidence for MINOR-2.** The verbatim R42 slices (canonical function, statement build, both comparison closures) compiled with Foundation on Linux and run against host SQLite 3.45.1 with an iOS-like schema: 26 of 26 checks pass.
- Rowid reuse: another app's row takes archived rowid 6; the R42 script (no rowid column) executes, both verifications are exact, the other app's row is untouched. The R41 script fails with `UNIQUE constraint failed: access.rowid`; the R41 comparison rejects the fresh-rowid restore.
- Rowid independence: the same data under rowids 6 and 41 is exact. A missing row, an extra live row or a changed value is not exact, at both sites.
- Refusals (fail-closed): undecodable value, missing `_rowid`, unknown column, table outside the allow-list, duplicate `(table, rowid)`.
- Others: empty archive against empty live state is exact; blob, NULL, quotes and NUL text round-trip exactly; a natural-key conflict leaves the script failed with nothing added; reversed row order is exact.

**Re-check of the rest:** no remaining defect.
- `rc_tcc_session_begin` (rc.m:126-232), `rc_tcc_read_probe` (rc.m:415-618), `rc_tcc_exec_sql` (rc.m:643-827) and `rc_tcc_db_snapshot` (rc.m:869-1066) are byte-identical to R41, where they were re-read in full. `rc_tcc_db_snapshot` frees what the helper hands out, and the helper now frees on failure.
- `ProfileEngine.swift` outside the 5 hunks is byte-identical to R41.

## Q2 — findings

**0 findings.**

INFO (not blocking):
- **INFO-1** rc.m:129 — `-Wnontrivial-memaccess` on the `memset` of `rc_tcc_session_t`. Present at HEAD rc.m:128.
- **INFO-2** rc.m:333, rc.m:392 — `-Wsign-conversion` in `rc_tcc_read_remote_file`; only with that warning enabled.
- **INFO-3** rc.m:812-816 — on the catch path the result of the dealloc-driven `destroyRemoteCall` is not traced.
- **INFO-4** rc.m:434, rc.m:878 — the `remote` locals in `rc_tcc_read_probe` and `rc_tcc_db_snapshot` have no `objc_precise_lifetime`.
- **INFO-5** Project build — `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS` is not set (pbxproj:231, 296).
- **INFO-6** (new, wording) The notes say the archived `_rowid` "is used to dedup archive entries". It is not: a duplicate `(table, rowid)` refuses the whole restore (ProfileEngine.swift:4714-4721), as in R41. That is fail-closed and fine, but it is a refusal, not a dedupe.

Restored TCC rows now get fresh rowids. Nothing in the tree reads TCC rowids except the archive validators, so this has no functional effect that I could find.

## Q3 — verdict

**PASS — 0 BLOCKER, 0 MAJOR, 0 MINOR, 0 NIT, + 6 INFO.**

- **Clear to build:** yes. `rc.m` compiles as before, with only the pre-existing `memset` warning.
- **Clear to device-test:** yes. Worth trying once: create a profile, grant one new permission to another app, switch back to the profile. That is the case MINOR-2 fixes.
- **Clear to commit:** yes, as "R41 findings fixed".

No repository file was modified.

## Evidence (scratch, `/tmp/sbxr42glm/`)

- `rc_r42.m`, `ProfileEngine_r42.swift` — CR-stripped and plain copies of the reviewed files.
- `rf/gen_and_run.py`, `rf/rfc42_harness.c` — the 8 original scenarios. `rf/gen2.py`, `rf/rfc42_harness2.c` — the 10 extended scenarios.
- `sw/gen.py`, `sw/verbatim.py`, `sw/tcc_harness.swift` — R42 slices and the verbatim proof. `sw/tcc_harness_r41.swift` — the R41 control. `sw/orch.py` — the 26 checks.
- `compile_cmd.sh`, `rc_r42-O0.o`, `rc_r42-O2.o` — whole-file Objective-C compile.
