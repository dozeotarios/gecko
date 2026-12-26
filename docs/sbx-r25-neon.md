# ROW 25 Re-Review — Lane-P Child-Path Fix (`sbx_issue_own_readwrite()`)

**PASS - 0 findings**

Diff verified identical to workspace state (`git -C /root/gecko diff Gecko/kexploit/pe/sbx.m` matches `/tmp/sbxfix/r25.diff`, exit 0). All three R24 NITs are resolved cleanly; clear to commit -> CI IPA -> device test.

---

## Q1. Compiled Rules Confirmation (`file-issue-extension`)

Confirmed from `/tmp/sbxfix/r20/container_ipsw.sb`, `/tmp/sbxfix/r20/dag.txt`, and `/tmp/sbxfix/platform.sb` for class `com.apple.app-sandbox.read-write` with held extension `com.apple.sandbox.container` (`HOME = FRONT_USER_HOME = /private/var/mobile`):

- **All 5 `(deny file-issue-extension ...)` rules in `container`** (matching all 9 edges to deny terminal `a07e`, `DEC flags=0x5`, in `dag.txt`):
  1. `container_ipsw.sb:9215-9224` (`a07d -> a07e`): `/System/Library/Caches/{apticket.der, com.apple.factorydata, com.apple.kernelcaches}` — no match.
  2. `container_ipsw.sb:9225-9233` (`a07c -> a07e`): `/private/var/hardware/FactoryData`, `/usr/standalone/firmware/apticket.der` — no match.
  3. `container_ipsw.sb:9375-9380` (`_filter7:143-150`, `5ea4 -> a07e`): `${FRONT_USER_HOME}` AppGroup `\.com\.apple\.` — no match.
  4. `container_ipsw.sb:9381-9387` (`5ea1 -> a07e`): `PersonaVolumes` AppGroup `\.com\.apple\.` — no match.
  5. `container_ipsw.sb:9520-9555` (`_filter20:321-350` -> `_filter19:296-320`, `5dab/5dad/5dae/5db3/5db6 -> a07e`):
     - `container_ipsw.sb:310` (`5dad -> a07e`, `...(/Documents|/Documents/Inbox)$`) **denies bare `.../Documents`**, while **not matching `.../Documents/.sbx_rw`**.
     - `container_ipsw.sb:303`, `312`, `331`, `9531`, and `_filter17:276-284` do not match `.../Documents/.sbx_rw`.
- **Allow rule (`container_ipsw.sb:9406-9519`, `_filter79:2000-2015`):** In `dag.txt:33-72`, the Rule 5 deny subgraph (`5da3..5db6 -> a07e`) executes before the allow subgraph (`5db7..5dcf -> a07f`). `.../Documents/.sbx_rw` falls into `5db7` -> `_filter79` (`C:2011`, `...(/tmp|/Library|/Documents)(/|$)`) -> **ALLOW (`a07f`)**.
- **Platform & baseline:** `platform.sb:10855-10870` denies only `oopjit` / `swift-playgrounds` / `/private/var/OOPJit` -> `allow`. `container` returns a definitive terminal (`a07e`/`a07f`, not `a080` delegate), so `baseline` is not consulted. `file-write-create`, `file-write-data`, and `file-write-unlink` on `.../Documents/.sbx_rw` are allowed in `container` and `platform`.

---

## Q2. Decompiled Path Resolution & Post-Consume `unlink()` Safety (`sandbox_decomp.c`)

- **Resolved vnode path:** `FUN_fffffff009fcfdc8:44112` (and mac_syscall case 5 at `23409`) calls `FUN_fffffff009faf05c:3240-3321` -> `vnode_lookup` (`func_0xfffffff00800292c:3258`). On first-try lookup success (`.../Documents/` or created `.../Documents/.sbx_rw`), `pcVar5` (`tail_name`) is `NULL` (`D:3290`, written to `*param_3` at `D:3303-3304`) and `*param_4` receives the resolved vnode (`3308`). `FUN_fffffff009fd04a8:44377-44405` puts `vnode` at `ctx+0xf0` and `tail_name` at `ctx+0xf8` (`ctx+0x1a8 = 0`). Path filters (`FUN_fffffff009fc06d0:32046-32063`) and extension filters (`32304`) call `FUN_fffffff009fbfa44:31248-31256` -> `FUN_fffffff009faeedc` (`D:31254`) -> `vn_getpath_ext_with_mntlen` (`func_0xfffffff0080046e0:3205`), reconstructing the canonical vnode path without a trailing slash (`.../Documents` for `.../Documents/`, hitting `...(/Documents|/Documents/Inbox)$`, and `.../Documents/.sbx_rw` literally for the child, including via the `ENOENT` parent-fallback + `strlcat` path at `3259-3285, 3210-3214`).
- **Post-consume `unlink()` safety:** `case 6` (`23761-23860`) -> `FUN_fffffff009fcef8c` (`43186-43227`) -> `FUN_fffffff009fcf244` (`43348-43555`) stores only a `smalloc`-copied path string (`ext+0x40`), `pathlen` (`ext+0x48`), and scalar IDs (`+0x50..+0x58`), with no vnode reference. `Sandbox.kext` has no unlink-triggered extension revocation hook (`FUN_fffffff009fd1128` runs only on `copyout` failure and explicit release; `FUN_fffffff009fcfd8c` only handles `com.apple.sandbox.pty`; `FUN_fffffff009fce424` only backfills IDs on create). `rewrite_file_ext` (`sbx.m:325-355`) and `FUN_fffffff009fcfaf4` (`43771-43807`) never touch disk.

---

## Q3. Line-by-Line Review of `/tmp/sbxfix/r25.diff` (`sbx.m:490-710, 940-973`)

- **Comments & anchors (`sbx.m:494-512, 647-651, 655-659, 671-673`):**
  - `_filter79` anchors `(C:2000, C:2011)` (`496`), deny anchors `(C:296, C:310-312, C:9520)` (`499-500`), and decompile anchors `(D:3290, D:3303-3304)` and `(D:31254)` (`507-508`) all verified exact against `container_ipsw.sb` and `sandbox_decomp.c` (`R24 NIT-1` fixed).
  - Inner comment at `655-656` (`"(a pre-existing one is reused and removed on success)"`) matches `if (cres == 0 || created)` (`670-673`) (`R24 NIT-2` fixed).
- **`PATH_MAX` / `snprintf` (`sbx.m:652-654`):** `char child[PATH_MAX]` (`1024`, matching kernel `copyinstr` `0x400` limit at `sandbox_decomp.c:23331, 44038`); `cn > 0 && (size_t)cn < sizeof(child)` prevents negative cast wraparound and truncation; `dir` always ends in `"Documents"`.
- **Create / FD / `unlink` logic (`sbx.m:660-682`):**
  - `open(child, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)` closes `fd` immediately when `fd >= 0` (no FD leak), tracks `created = true` only when newly created, logs non-`EEXIST` failures with `errno`, and still attempts `sbx_consume_own_readwrite(child)`.
  - `if (cres == 0 || created)` (`670`) runs after `sbx_consume_own_readwrite(child)` and before `if (cres == 0) { issued = true; return 0; }` (`679-682`), cleaning up newly created `.sbx_rw` on both success and failure and clearing a stale `.sbx_rw` on success.
  - `if (unlink(child) != 0 && errno != ENOENT)` (`674`) logs genuine unlink errors while suppressing false `ENOENT` logs when `open()` failed non-`EEXIST` yet `cres == 0` succeeded via `FUN_9faf05c` parent fallback (`R24 NIT-3` fixed).
- **`errno` & logging (`sbx.m:566-590, 665-667, 674-677, 964-972`):** `sbx_issue_token` resets `errno = 0` before `issue(extension_class, path, 0)` (`964`); `errno` is preserved across `free(token)` in both `sbx_issue_token` (`969-971`) and `sbx_consume_own_readwrite` (`582-583`), and read directly after failed `open()` and `unlink()`.
- **Candidate dedupe (`sbx.m:644-645`):** Exact for `ncand <= 2`.
- **`issued` flag (`sbx.m:596-597, 680, 685`):** Set only on `cres == 0` or `sbx_consume_own_readwrite(dir) == 0`; never set on failure; short-circuits repeat calls.
- **No FD leak / No UB:** Confirmed.

---

## Q4. Remaining Findings & Blocker Check

**PASS - 0 findings.** No BLOCKER, MAJOR, MINOR, or NIT findings; ready for commit -> CI IPA -> device test.
