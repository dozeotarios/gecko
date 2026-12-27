# sbx row 33 — TCC.db RemoteCall rewrite in ProfileEngine.swift (GLM review)

Read-only review of `/tmp/sbxfix/r33.diff` (510 lines, sha256 9209e19c…) against the
working tree at HEAD `0a804d6`. Verified before reading: the frozen diff equals
`git diff` (1 file, +223/−200), `Gecko/classes/ProfileEngine.swift` is the only modified
file, and the tree sha256 (a0912cab…) matches the notes. Nothing was modified except this
file; scratch work lives in /tmp/sbxr33glm/.

## Verdict

VERDICT: FINDINGS (11) — 0 BLOCKER, 0 MAJOR, 2 MINOR, 7 INFO, 2 NIT.
Q1 yes (correct and fail-closed; nothing destructive happens without a verified capture).
Q3 clear to commit → CI IPA → device test; both MINORs are follow-ups, neither is in the diff.

## Q1 — is the switch correct and safe?

Yes. Checked by reading (no swiftc on this box), a Python-sqlite3 replay of the exact
SQL shapes, and targeted experiments.

- **Types / definite initialisation.** Every construct the diff adds already compiles at
  HEAD in `Gecko/classes/TCCDumpStore.swift`: `var snapshot = rc_tcc_db_snapshot()` +
  `defer { rc_tcc_db_snapshot_free(&snapshot) }` (TCCDumpStore.swift:47-48 ≡
  ProfileEngine.swift:4385-4386), `Int32(RC_TCC_PROBE_OK)` / `Int32(RC_TCC_FILE_OK)`
  (TCCDumpStore.swift:61,68 ≡ 4387,4390), optional `db_data` (TCCDumpStore.swift:69 `guard
  let dbData = snapshot.db_data` — so the field is an IUO; `!= nil` and `!` at
  ProfileEngine.swift:4397-4398/4410 are legal). `let liveColumns` (4651) is assigned in
  the only switch case that falls through; the other two return (4656, 4660). Field
  names used in Swift match `rc.h:63-81` exactly.
- **Snapshot staging.** `TCC.db` + optional `TCC.db-wal` are written to a private tmp dir
  (4404-4423), the `-shm` is deliberately not staged. Replayed with Python sqlite3: a copy
  of a WAL-mode db with uncheckpointed frames and no `-shm` opens, recovers the WAL, and
  `PRAGMA wal_checkpoint(TRUNCATE)` + `integrity_check` pass with the WAL's rows visible
  (4 configurations: wal/journal × fresh/uncheckpointed, all OK).
- **Cleanup on every path.** `tccSnapshotCopy` removes the dir after a failed write
  (4412, 4420); both consumers remove it via `defer` registered before any `guard`
  (4513, 4663); the C buffers are freed by `defer` (4386) after the `Data` copies are
  made (4410, 4418). No path leaks a handle or a dir.
- **State machine.** `tccCaptureRowsAndTables` sets the flag false first (4497) and only
  the success paths set it true (4500, 4569). Capture failure refuses the destructive
  reset (4588-4591); an unwritable `tcc.json` clears the flag (4593). `rc != 0` clears it
  (4615-4618, 4714-4718). Verification always ANDs the flag (4623, 4730). `.absent`
  keeps the old semantics (capture → empty archive; restore → refused, as the old
  `guard stat == 0` did).
- **SQL literals.** `tccSQLLiteral` (4455-4490) round-trips every SQLite class:
  NULL, INTEGER incl. `Int64.min` as `(-9223372036854775807-1)`, REAL via `%.17g` with a
  forced `.0`, ±Inf as `±9e999`, NaN→NULL, TEXT with doubled quotes, TEXT with embedded
  NUL via `CAST(x'…' AS TEXT)`, BLOB as `x'…'` (empty blob stays a blob). My replay
  captured 6 rows with all of those values, ran the literal `DELETE`, rebuilt the
  literal `INSERT`s and compared a fresh capture with the archive: equal in all 4 runs.
  So no C-string in `rc_tcc_exec_sql` can contain a NUL.
- **Atomicity.** The script is `BEGIN IMMEDIATE; …; COMMIT;`. A failing statement makes
  `sqlite3_exec` stop with the transaction still open; `sqlite3_close_v2` at rc.m:751
  rolls it back. The comment at rc.m:634-636 ("sqlite3_exec wraps in a transaction") is
  wrong but the code's behaviour is right because the Swift side supplies BEGIN/COMMIT.
- **Delete scope matches the capture.** Same predicate in both
  (`CAST("client" AS TEXT) LIKE '%kw%' COLLATE NOCASE`, 4529 vs 4609), quotes doubled,
  both tables. This is a real improvement over HEAD's remote branch, which deleted only
  `access`, with BINARY collation, without a transaction, without verification, and
  returned `keywords.count` as the row count (diff lines 201-213).

## Q2 — remaining findings

| # | Grade | Where | Finding |
|---|---|---|---|
| 1 | MINOR | rc.m:701-736 (dependency, not in diff) | `rc_tcc_exec_sql` opens the live db with no `sqlite3_busy_timeout`; the "15 s" is `RemoteArbCallWithTimeout(15)`, not a SQLite busy timeout. If tccd is mid-write, `BEGIN IMMEDIATE` returns `SQLITE_BUSY` (5) immediately → "reset/restore via tccd RemoteCall failed rc=5". Fail-closed, but spurious. Fix: one more remote call `sqlite3_busy_timeout(db, 5000)` after the open; also correct the comment at rc.m:634-636. |
| 2 | MINOR (low likelihood) | rc.m:853-906 (dependency) | The snapshot reads `TCC.db`, then `-wal`, with no lock or stability check. If tccd checkpoints between the two reads, the pair is torn. Reproduced (/tmp/sbxr33glm/torn3.py): a 400-row db read that way fails `quick_check` ("Rowid 351 out of order") → "capture failed; destructive reset refused" (fail-closed), and in small layouts the copy passes checks but reads wrong rows (torn.py). TCCDumpStore.swift:155 already names this for the dump tool. Fix: re-read the db size + header bytes 24-27/92-95 after the WAL read and retry once on change. |
| 3 | INFO | rc.m:870-885 | A 0-byte or <16-byte `TCC.db` is reported as `HEADER_MISMATCH` (−11), so the lane logs "snapshot failed (tccd RemoteCall status -11)" where SQLite itself treats a 0-byte file as a valid empty db (verified). The Swift `db_bytes > 0` guard (4397) is therefore unreachable. Fail-closed; map bytes==0 to "empty" in rc.m if a truncated TCC.db is ever seen. |
| 4 | INFO | 4602 vs 4622 (pre-existing) | An empty keyword matches everything (`LIKE '%%'`, verified): the capture archives all rows, the delete filters it out (4602), and the residual check uses the unfiltered `keywords` (4622) → guaranteed "FAIL (N residual)". Filter empties once at the top of both entry points. |
| 5 | INFO | 4624, 4732 | When the residual/actual capture itself fails, the verify line still reads "FAIL (0 residual row(s))" / "exact verification FAIL"; only the preceding "tcc: snapshot failed (…)" line says why. Suggest "UNVERIFIED (capture failed)". The old "PASS (N deleted)" count is also gone; log `rows.count`. No code parses these strings (checked). |
| 6 | INFO | 4626 | Return value is now 0 when verification fails (HEAD returned `rows.count`). Consistent: callers use the flag (6778-6779, 7391-7392) or compare against the expected count (7519-7520). |
| 7 | INFO | 4587→4614 | Capture at T1, delete by pattern at T2: a grant written in between is deleted without being archived. Pre-existing two-step design; the window grew by the snapshot staging (two tccd sessions). |
| 8 | INFO | ContentView.swift:5264-5275 (out of diff) | `nukeTCCReset` still keeps a direct `stat`/open fallback on the live TCC.db. Dead under the platform profile (denied → reported), harmless; `ProfileEngine.swift` itself has no direct access left (grep: no `tccPath`, `statTCCDatabase`, `vfs_make_accessible` or `sqlite3_open_v2` on the TCC path). |
| 9 | INFO | rc.m:644, rc.m:737-744 | The full SQL (archive rows on restore) is written to the persistent trace; on an exec transport timeout the code closes a handle the remote thread may still be using and reports failure while the SQL may still commit — the next verification catches it. |
| N1 | NIT | 4404 | A `gecko_tcc_snapshot_<UUID>` dir holding a copy of TCC.db survives in tmp if the process dies mid-operation (sandboxed, iOS purges tmp; no sweep). |
| N2 | NIT | 4620-4621, 4719 | `killDaemon` results are ignored; if the direct SIGKILL is denied ("direct denied errno=…", 433) mobile tccd keeps its in-memory state after the remote write. Same pattern as HEAD. |

Not findings, checked: unpatched direct access (none in ProfileEngine.swift); removed
symbols still referenced (none); `archiveDatabaseInputs` no longer carries a TCC input
(5807-5810) and the manifest never required one (ProfileArchiveManifest.swift:593); LIKE
wildcards `%`/`_` inside keywords behave the same in capture and delete (pre-existing).

## Q3 — commit / CI / device

Clear to commit. The CI build is the first compile of this code; the only thing it can
surface that reading cannot is a warning-level nit, since every construct has a compiled
twin in TCCDumpStore.swift. Device test should prove, in this order:

1. `captureAndResetTCC(keywords, archive: dir, resetAfterCapture: false)` on a device with
   uncheckpointed WAL frames → "captured N row(s)", `tcc.json` has N rows, no residual
   `gecko_tcc_snapshot_*` dir in tmp.
2. Reset with `resetAfterCapture: true` → "verify tcc reset: PASS (0 residual row(s))",
   repeated ≥10× back-to-back to exercise the tccd respawn after `killDaemon` (watch for
   "tccd RemoteCall status -2/-3" in the snapshot-failed line).
3. `restoreTCC` → "restored N/N row(s), exact verification PASS", including a row with a
   BLOB and one with an embedded NUL if present.
4. No `rc=5` in the trace; if one appears, finding 1 is confirmed on device.
