# BRIEF R12 — adversarial review of the R11 implementation (issue + consume)

Round 11 is implemented (uncommitted in /root/gecko). Your job: try to BREAK
it. Read the working-tree diff yourself (`git -C /root/gecko diff`), the R11
reports (`docs/sbx-r11-neon.md`, `docs/sbx-r11-glm.md`), and the R10 synthesis
(`docs/sbx-r10-synthesis.md`). Do NOT edit source files. Report only.

## The diff under review (3 files, ~112+/28-)

- `Gecko/kexploit/pe/sbx.h`   : `void *sbx_sandbox_sym(const char *name);`
- `Gecko/kexploit/pe/sbx.m`   : new `sbx_sandbox_sym`; new
  `static int sbx_issue_own_readwrite(void)` (HOME → realpath → `<container>/
  Documents` → `sandbox_extension_issue_file("com.apple.app-sandbox.read-write",
  path, 0)` → `sandbox_extension_consume(token)` → free);
  `sbx_escape()` now calls `sbx_issue_own_readwrite()` after find_sandbox and
  BEFORE `rewrite_table`; the `if (rewritten == 0) return -1;` guard was
  removed; `sbx_issue_token` now resolves via `sbx_sandbox_sym` and frees with
  `free()`.
- `Gecko/kexploit/pe/vfs.m`   : `vfs_init_sandbox_api` uses `sbx_sandbox_sym`
  for `sandbox_extension_consume`/`_release`; unused `g_sandbox_library`
  removed.

## Questions — answer each with file:line / decompile-address evidence

Q1. SYMBOL RESOLUTION. Is `dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file")`
    guaranteed to succeed in the Gecko process on iOS 18.1.1 (arm64e, chained
    fixups, shared cache)? Is the 3-path dlopen fallback
    (`/usr/lib/system/libsystem_sandbox.dylib`, `/usr/lib/libsandbox.dylib`,
    `/usr/lib/libSystem.B.dylib`) actually correct on device? Is the libSystem
    re-export claim (libSystem.B → libsystem_sandbox) verifiable from the SDK
    tbd or ipsw? Any PAC/calling-convention risk in dlsym'ing a function
    pointer cast to a typed function pointer?

Q2. THE ISSUE CALL. Given the extension-class string and path built in
    `sbx_issue_own_readwrite`, does `FUN_fffffff009fd04a8` (issue, type 0)
    really evaluate op 0x0e with a context whose class == `"com.apple.app-
    sandbox.read-write"` and whose path is the absolute canonical
    `/private/var/.../Documents`? Does the flags=0 choice survive the
    issued-side "sandboxed caller must have (flags & 0xfffc3fff)==0" check?
    Does the container rule branch (container.sb:708-764) match that exact
    path — in particular the `regex` anchor `...(/Documents|/Documents/Inbox)$`
    AND the `(require-any (subpath "${FRONT_USER_HOME}") (subpath "${HOME}"))`
    leg given Gecko's actual container path? What is FRONT_USER_HOME in the
    container profile (container.sb:10-30)?

Q3. CONSUME / INSERT. After `sandbox_extension_consume`: does the new class
    node land in bucket 0 (`djb2("com.apple.app-sandbox.read-write") % 9 ==
    0`), in the SAME ext_set (`S+0x10`), and is the extension entry inserted
    in a form the evaluator's `(extension "X")` accepts (type 0, flags 0, hmac
    ignored, handle >= 1, has_vnode_id=1, storage_class linked into the second
    table)? Does consume reject a token issued in the same process for a
    sandboxed caller (any restriction)? Does it reject because the path's
    vnode does not exist (does `/private/var/.../Documents` exist? —
    Documents is pre-created in the data container)?

Q4. REWRITE. `rewrite_table` runs after the issue+consume. It walks all 9
    buckets, so the new entry is rewritten: `pathlen` 94→1, path → "/\0",
    flags bit 3 cleared. Verify: (a) the RMW window at ext+0x38 (32 bytes)
    covers flags (0x38), path ptr (0x40), pathlen (0x48), has_id (0x50),
    storage_class (0x51), fsid (0x54) — and NOT fileid (0x58) or the
    sc_next/sc_prev links (0x60/0x68); (b) the smalloc header at path-0x10
    (magic 0x73626f78, size = pathlen+0x11) is left consistent — teardown
    uses the header, not the field; (c) nothing later reads `pathlen` as
    "len of the original string" and gets confused (e.g. the
    hash/set helpers, `find_sandbox`'s score_ext_set, or the release path).

Q5. EVALUATION AFTER REWRITE. Does `(extension "com.apple.app-sandbox.read-
    write")` with path "/", pathlen 1, prefix (bit3 clear) match ANY query
    path (the `strcmp(path, "/")==0` fallback)? Does baseline.sb:4037 then
    produce ALLOW for `file-write-create`/`file-write-data` on
    `/private/var/mobile/.rooootwashere` under the container profile (profile-
    flag `generic-sandbox-extension-support` set)? Is there any EARLIER
    matching rule in container or platform that would decide before baseline
    (allow or deny)? Is there any later deny that matters (first-match-wins)?

Q6. REGRESSIONS & ORDERING.
    - `sbx_issue_own_readwrite` uses `NSHomeDirectory()`/`getenv("HOME")`.
      Is HOME guaranteed to be `<container>` inside a Sideloadly app? Does
      `realpath()` work inside the sandbox (is `/var`→`/private/var` resolved)
      and does the result end with no trailing slash? What if HOME is unset
      or `NSHomeDirectory` fails (fallback path correctness)?
    - static `bool issued` guard: would a failed issue (e.g. before the
      sandbox screen is displayed, or a transient EPERM) permanently disable
      retry? (Current code: only set on success — confirm.)
    - Removing `if (rewritten == 0) return -1;` — does any caller rely on
      sbx_escape returning -1 when nothing was rewritten (GeckoManager
      reporting, retry logic)?
    - vfs.m: does anything else still reference `g_sandbox_library`? Does
      `vfs_sandbox_grant` now issue+consume for arbitrary paths and could that
      ever be harmful (e.g. a path whose issue succeeds but consume inserts a
      duplicate class node / leaks)? Is `sbx_sandbox_sym` safe to call before
      the sandbox is active?
    - Compilation: ObjC/ARC implications of `NSString *`, C99 declarations
      after statements in `sbx.m` (compiled with the project's flags) — will
      xcodebuild accept it? Any unused-variable warnings that could be errors?

Q7. TEARDOWN / LEAKS. What happens at process exit (or `sandbox_extension_
    release`)? Is the consumed entry's `path` freed with the same smalloc
    free (`FUN_fffffff009fbf300`) — and does the header survive our 1-char
    rewrite? Could the doubled linking (ext bucket + storage-class list)
    double-free it?

Q8. BLIND SPOTS. Anything in the evidence that would still make the escape
    FAIL on device despite all of the above — e.g. the syscall number/ABI
    (op 5/6) needing the MAC_SYSCALL number or a leading arg, the issue path
    requiring an already-rewritten container extension (order!), the probe
    path `/private/var/mobile/.rooootwashere` being denied by platform before
    baseline, or the open() happening before the issue anyway.

Deliverable: `docs/sbx-r12-review-<you>.md`:
  VERDICT: PASS (ship) / PASS-WITH-FIXES / FAIL, plus a numbered finding list
  with severity (BLOCKER/MAJOR/MINOR/NIT), each with file:line or decompile
  address evidence, and for each fix a concrete minimal suggestion.
