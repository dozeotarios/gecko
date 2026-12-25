# BRIEF R8 — is a *persistent* profile-pointer swap teardown-safe? (analysis only, 30 min box)

Repo: `/root/gecko` (Gecko for iPhone11 A13 iOS 18.1.1). Nothing to edit in the app.
Artifacts on this box (all from the EXACT build, kext `com.apple.security.sandbox`
2401.40.25.0.0):

- `/tmp/sbxfix/sandbox_decomp.c` — Ghidra decompile (line refs below are this file)
- `/tmp/sbxfix/kexts2/com.apple.security.sandbox` — binary (unslid base 0xfffffff007004000)
- `/tmp/sbxfix/symmap/kernelcache.release.iphone12b.decompressed.symbols.json`
- `/tmp/sbxfix/xnu/xnu-11215.41.3/` — xnu source (same generation as the device)
- `/root/gecko/docs/sbx-round7-analysis.md` — the round-7 map of the evaluator (profile
  struct layout, `*(sandbox+0x00)` = profile pointer, op table offsets, return encoding)
- `/root/gecko/docs/sbx-r7-neon.md` — Neon's corrections to that map
- `/root/gecko/Gecko/kexploit/pe/sbx.m` — current escape code (rewrites extension paths to "/")

## Established (round 7 + the offline blob decode done since)

1. `*(sandbox+0x00)` (sandbox = `*(label+0x10)`) is the evaluated profile pointer; in
   `FUN_fffffff009fbfe04` the process profile is read as `lVar7 = *param_1` and handed to
   the eval callback `FUN_fffffff009fc05e4(ctx, profile, op, state)` (L31580).
   `sandbox+0x08` is the second (autobox) profile pointer, `sandbox+0x10` is ext_set.
2. The builtin `container` profile struct is a shared heap object in zone
   `DAT_fffffff007e0cd58`; its blob is `__TEXT,__const` (read-only). Patching it globally was
   rejected in round 7 (Design A' panic risk for other container apps).
3. The global platform profile sits at `&DAT_fffffff007e0ea30` (`__DATA_CONST,__const`,
   written once at kext start, disasm `r7/init_dis.txt` lines 1024-1060): blob
   `0xfffffff00776efb0` size `0x22e59`, offsets at +0x20..+0x38 =
   (0x2e, 0x1b0, 0x13e48, 0x2e), +0x44 u16 = 0, +0x4b/+0x4c = 0, +0x88/+0x90/+0x98 = 0x2e,
   +0xa8 (name) = 0, +0xb0 (collection) = 0 (never written by the init). It is `(allow default)`
   with a set of `deny` clauses (sbdec/platform.sb).
4. Every sandboxed op evaluates the platform profile FIRST, then the process profile
   (`FUN_9fbfe04` L31582/L31658+). So pointing the process profile at the platform profile
   means "evaluate platform twice" — allow when platform allows.
5. Teardown: `FUN_9fcce38(sandbox, ...)` (L41611) calls `FUN_9fc72c0(*param_1)` — i.e. it
   RELEASES `*(sandbox+0x00)`. `FUN_9fc7234` (L37111) is the retain. Both go through
   `func_0xfffffff007ef92d0(DAT_fffffff007e0cd58, profile, 0x40, 0x44, delta)` — some refcount
   ledger keyed by profile pointer (this is the open question). All count failures print via
   `func_0xfffffff0085d2df8("\"%s: underflow\" @%s:%d")` — verify whether that is a panic.
6. `FUN_9fc7550` (L37314) is the profile destructor reached from `FUN_9fc72c0` when the ledger
   lets it through: it does `FUN_9fbf084(*param_1)` (= free the blob pointer!), walks the
   +0xc0 regex pointer array, etc. For `&DAT_fffffff007e0ea30` that would free a `__TEXT,__const`
   pointer.
7. The offline decode of the builtin collection (`0xfffffff007791e10`) is done: records 0x188
   bytes starting 0x2be, `container` record at 0xbf16, its `+0x20` (op-table) = record+8 with
   249 u16 entries (e.g. op 0x0f → 0x5d74, 0x1f → 0x5a38, 0x20 → 0x5a31), rule_base 0x1adf8,
   node_base 0x6b200. (Saved in this session; do not redo.)

## The candidate fix this brief is judging (Design P)

**Persistent swap, no restore**: write `*(sandbox+0x00) = &DAT_fffffff007e0ea30 + slide`
(one 8-byte KRW write from `sbx_escape`), leave the rest of the sandbox untouched
(ext_set / autobox pointer stay as they are), and never restore. The app then runs
unsandboxed (platform profile only) for its whole life — all writes, renames, unlinks,
truncates work. Otherwise the current code restores after one `open`, so every later write
has to be wrapped in a swap window (optionally `Design W`).

## QUESTIONS (answer each with file:line evidence; say NOT VERIFIED if you cannot)

Q1. **Ledger semantics**. What exactly is `func_0xfffffff007ef92d0` (find its symbol in the
    kernelcache symbols json; it is a xnu function). Signature/args (zone, ptr, 0x40, 0x44,
    delta). What does a 0 return mean vs non-zero? Is there a per-process/per-cpu tracker
    (`FUN_9fc7144` returns something with bytes at +0xc/+0xd — what is that object)?

Q2. **What is the ledger count for `&DAT_fffffff007e0ea30` (platform profile)?** Was the
    platform profile ever retained (count >= 1), or is it outside the ledger? If our sandbox
    dies with `*(sandbox+0x00) = platform`, `FUN_9fc72c0(platform)` runs `92d0(..., -1)`:
    does it return 0 (→ "underflow" panic string) or non-zero (→ `FUN_9fc7358` →
    `FUN_9fc7508` → `FUN_9fc7550` → frees the static blob `0xfffffff00776efb0`)?

Q3. **Is `func_0xfffffff0085d2df8` a panic (noreturn) or a log?** Find its symbol. If it is
    `panic()`, then any ledger mismatch at process exit = kernel panic — the whole question.

Q4. **Verdict on Design P**: is the persistent swap safe against teardown as-is? If NOT,
    give the exact smallest compensating kernel write (e.g. add +1 to the platform's ledger
    entry / remove the container entry / point sandbox+0x08 too ...), with offsets.

Q5. **Alternative (Design W — windowed swap)**: `*(sandbox+0x00) = platform` for the duration
    of one op (`open`/`write`/`rename`/`unlink`/`truncate`/`chmod`) and restore right after.
    Confirm no other kext path holds the pointer across calls (no caching), and that only
    our process's threads matter (sandbox object is per-process: confirm the struct at
    `*(label+0x10)` is per-domain and not shared — `FUN_9fccab0` L41540-41605 creates it).

Q6. **Evaluator special cases**: confirm that when the process profile IS the platform
    profile object (pointer equal to `&DAT_fffffff007e0ea30`), `FUN_9fbfe04`/`FUN_9fc05e4`
    behave normally (e.g. `+0x18` parent = 0 → no delegate loop; `+0x44` flags = 0 → no
    extend bit; no `FUN_9fc283c` "platform sandbox invalid" reachable when it allows).
    Also confirm no code compares the process profile pointer against the platform pointer
    to treat it specially (grep the decompile for `DAT_fffffff007e0ea30` uses).

Q7. **Is the platform profile's mask/state OK to be used as a process profile?** (see
    `FUN_9fc6328` / `FUN_9fc5b3c` / `FUN_9fc5d0c` / `FUN_9fc5fd4` / `FUN_9fc6124` calls in
    init and the copies made at 0x...e0e650 after them — do those globals belong to the
    platform profile only, or are they used when any profile is evaluated?)

Q8. **Residual risk list** for Design P (what could still crash/deny on device), ranked.

## Output

Write your answer to `/root/gecko/docs/sbx-r8-<yourname>.md` (GLM → `sbx-r8-glm.md`,
Neon → `sbx-r8-neon.md`), with `file:line` evidence for every claim, a 3-line verdict at
the top, and a final section "TASKS FOR THE IMPLEMENTER" (nothing else). Then reply in the
pane with only the verdict.
