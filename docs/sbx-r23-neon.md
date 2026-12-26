# ROW 23 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**PASS - 0 findings**

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r23.diff`, exit 0). The sole delta from `r22.diff` fixes the stale inline comment at `sbx.m:648-649` (`R22 NIT-1`). All R21 and R22 findings are resolved; clear to commit -> CI IPA -> device test.

---

## Q1. Compiled Rules Confirmation (`file-issue-extension`)

Confirmed from `/tmp/sbxfix/r20/container_ipsw.sb`, `/tmp/sbxfix/r20/dag.txt`, and `/tmp/sbxfix/platform.sb` for class `com.apple.app-sandbox.read-write` with held extension `com.apple.sandbox.container` (`HOME = FRONT_USER_HOME = /private/var/mobile`):

- **All 5 `(deny file-issue-extension ...)` rules in `container`** (matching all 9 edges to deny terminal `a07e`, `DEC flags=0x5`, in `dag.txt`):
  1. `container_ipsw.sb:9215-9224` (`a07d -> a07e`): `/System/Library/Caches/{apticket.der, com.apple.factorydata, com.apple.kernelcaches}` — no match.
  2. `container_ipsw.sb:9225-9233` (`a07c -> a07e`): `/private/var/hardware/FactoryData`, `/usr/standalone/firmware/apticket.der` — no match.
  3. `container_ipsw.sb:9375-9380` (`_filter7:143-150`, `5ea4 -> a07e`): `${FRONT_USER_HOME}` AppGroup `\.com\.apple\.` — no match.
  4. `container_ipsw.sb:9381-9387` (`5ea1 -> a07e`): `PersonaVolumes` AppGroup `\.com\.apple\.` — no match.
  5. `container_ipsw.sb:9520-9555` (`_filter20:321-350` -> `_filter19:296-320`, `5dab/5dad/5dae/5db3/5db6 -> a07e`):
     - Anchored regex `container_ipsw.sb:305-311` (`5dad -> a07e`, `...(/Documents|/Documents/Inbox)$`) **denies bare `.../Documents`**, while **not matching `.../Documents/.sbx_rw`**.
     - PersonaVolumes exact-dir (`303`, `5dab -> a07e`) and `Documents/Inbox(/|$)` (`312`, `_filter17:276-284`) do not match `.../Documents/.sbx_rw`.
- **Allow rule (`container_ipsw.sb:9406-9519`, `_filter79:2000-2015`):** Evaluated after the deny subgraph (`dag.txt:33-72`, `5da3..5db6` before `5db7..5dcf`). `.../Documents/.sbx_rw` falls into `5db7` -> `_filter79` (`...(/tmp|/Library|/Documents)(/|$)`) -> **ALLOW (`a07f`)**.
- **Platform & baseline:** `platform.sb:10855-10870` denies only `oopjit` / `swift-playgrounds` / `/private/var/OOPJit` -> `allow`. `container` returns a definitive terminal (`a07e`/`a07f`, not `a080` delegate), so `baseline` is not consulted. `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are allowed in `container` and `platform`.

---

## Q2. Decompiled Path Resolution & Post-Consume `unlink()` Safety (`sandbox_decomp.c`)

- **Resolved vnode path:** `FUN_fffffff009fcfdc8:44112` (and mac_syscall case 5 at `23409`) calls `FUN_fffffff009faf05c:3240-3321`, which calls `vnode_lookup` (`func_0xfffffff00800292c:3258`). On first-try lookup success (including `.../Documents/` and existing `.../Documents/.sbx_rw`), `pcVar5` (`tail_name`) is `NULL` (`3290`) and `*param_4` is the resolved vnode (`3308`). `FUN_fffffff009fd04a8:44377-44405` puts `vnode` at `ctx+0xf0`, `tail_name` at `ctx+0xf8`, with `ctx+0x1a8 = 0`. Path filters (`FUN_fffffff009fc06d0:32046-32063`) and extension filters (`32304`) call `FUN_fffffff009fbfa44:31248-31256` -> `FUN_fffffff009faeedc:3205` -> `vn_getpath_ext_with_mntlen` (`func_0xfffffff0080046e0`), yielding the canonical vnode path without a trailing slash (`.../Documents` for `.../Documents/`, hitting the `$`-anchored deny regex; `.../Documents/.sbx_rw` literally for the child, including via the `ENOENT` parent-fallback + `strlcat` path at `3259-3285, 3210-3214`).
- **Post-consume `unlink()` safety:** `case 6` (`23761-23860`) -> `FUN_fffffff009fcef8c` (`extension_create_file`, `43186-43227`) -> `FUN_fffffff009fcf244` (`extension_add`, `43348-43555`) stores only a `smalloc`-copied path string (`ext+0x40`), `pathlen` (`ext+0x48`), and scalar IDs (`+0x50..+0x58`), with no vnode reference. `Sandbox.kext` has no unlink-triggered extension revocation hook (`FUN_fffffff009fd1128` is called only on `copyout` failure and explicit release; `FUN_fffffff009fcfd8c` only handles `com.apple.sandbox.pty`; `FUN_fffffff009fce424` only backfills IDs on create). `rewrite_file_ext` (`sbx.m:325-355`) and `FUN_fffffff009fcfaf4` (`43771-43807`) never touch disk.

---

## Q3. Line-by-Line Review of `/tmp/sbxfix/r23.diff` (`sbx.m:490-700, 920-963`)

- **Comments (`sbx.m:494-510, 645-649, 653-657`):** Top block accurately documents `_filter79`, Rule 5 exact-dir regexes, and `ctx+0xf8`/`FUN_9fbfa44 -> FUN_9faeedc`. Inline comment at `648-649` (`"Create the child file first (the app's own container is writable before the escape) and fall back to the directory if the child issue fails."`) is now consistent with `653-657` and the implementation.
- **`PATH_MAX` / `snprintf` (`sbx.m:650-652`):** `char child[PATH_MAX]` (`1024`, matching kernel `copyinstr` `0x400` limit at `sandbox_decomp.c:23331, 44038`); `cn > 0 && (size_t)cn < sizeof(child)` guards negative returns and truncation cleanly; `dir` always ends in `"Documents"`.
- **`O_EXCL` / `create` / `unlink` / `created` (`sbx.m:658-672`):**
  - `open(child, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)` atomically detects creation (`fd >= 0` -> `close(fd); created = true;`), leaves any pre-existing file/dir/symlink untouched (`EEXIST`, no spurious warning, `created = false`), logs non-`EEXIST` create errors (`663-665`), and still attempts `sbx_consume_own_readwrite(child)`.
  - `if (created) unlink(child);` (`668`) runs after `sbx_consume_own_readwrite(child)` and **before** `if (cres == 0)` (`669`), cleaning up newly created `.sbx_rw` on both success and failure (including a writable guest Candidate 1 that fails `issue`).
- **`errno` & logging (`sbx.m:566-590, 663-665, 954-962`):** `sbx_issue_token` resets `errno = 0` before `issue(extension_class, path, 0)` (`954`), preventing stale `errno` from `open`/`unlink` leaking into `sbx_consume_own_readwrite`'s failure log (`569-570`); `errno` is preserved across `free(token)` in both `sbx_issue_token` (`959-961`) and `sbx_consume_own_readwrite` (`582-583`).
- **Candidate dedupe (`sbx.m:642-643`):** Exact for `ncand <= 2`.
- **`issued` flag (`sbx.m:594-595, 670, 675`):** Set only on `cres == 0` or `sbx_consume_own_readwrite(dir) == 0`; never set on failure; short-circuits repeat calls.
- **FD leaks / UB:** `fd` is unconditionally closed on `fd >= 0` (`661`); all buffers initialized and bounds-checked; variadic `0600` matches promoted `mode_t`; no UB.

---

## Q4. Remaining Findings & Blocker Check

**PASS - 0 findings.** No BLOCKER, MAJOR, MINOR, or NIT findings; ready for commit -> CI IPA -> device test.
