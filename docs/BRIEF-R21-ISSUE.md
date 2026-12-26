# BRIEF R21 — lane P path fix: issue the read-write extension for a CHILD of Documents

## Situation

Device log (2026-12-25 13:44):
`own read-write extension: issue failed for .../Application/<UUID>/Documents (errno=1: Operation not permitted)` —
so lane P (issue+consume `com.apple.app-sandbox.read-write` for our own Documents, then rewrite_table → "/")
never applies and `sandbox escape verification failed`.

## Root cause (settled by two independent evaluators)

The builtin `container` profile (Sandbox.kext collection blob, record at 0xbf16) for op 0x0e
(`file-issue-extension`) has

- an ALLOW rule whose path test for class `com.apple.app-sandbox.read-write` is
  `_filter79 = require-any(prefix /private/var/PersonaVolumes/ + regex ...(/tmp|/Library|/Documents)(/|$),
   require-any(subpath HOME, subpath FRONT_USER_HOME) + regex
   ^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/tmp|/Library|/Documents)(/|$),
   _filter78)`
- and a DENY rule whose regexes are anchored on the EXACT directory paths:
  `...(/Documents|/Documents/Inbox)$` and
  `...(/Library|/Library/Caches|/Library/Caches/Snapshots|/Library/Preferences|/Library/SyncedPreferences)$`
- deny wins over allow.

So issuing for `.../Documents` itself → **deny (EPERM)**; issuing for a CHILD path
`.../Documents/.sbx_rw` → **allow**. Verified two ways:
- my blob DAG evaluator: /tmp/sbxfix/r20/ev.py + vm.py
- ipsw_parser `Sandbox.check`: /tmp/sbxfix/r20/q2.py, q3.py (results: `APP/Documents` deny,
  `APP/Documents/` allow, `APP/Documents/x` allow, `APP/Documents/Inbox` deny, `APP/Library/Caches` deny,
  `APP/tmp` allow, `APP/` deny baseline). ipsw's own decompiled container rules:
  /tmp/sbxfix/r20/container_ipsw.sb (allow rule ~line 9394, deny ~9520, `_filter17/18/19/20/79` at top).

The evaluated path is the resolved vnode's path: the issue path builds ctx with path at ctx+0xf8 from
`FUN_9faf05c`'s 3rd output, which is NULL on first-try lookup success (sandbox_decomp.c:3240-3330, 44192),
then path filters call `FUN_9fbfa44` (sandbox_decomp.c:31227) → `FUN_9faeedc` to materialise the path
from the vnode (ctx+0xf0). Hence a trailing slash on the directory does NOT dodge the anchored deny regex.

## The change (only file: Gecko/kexploit/pe/sbx.m, diff at /tmp/sbxfix/r21.diff)

In `sbx_issue_own_readwrite()`'s candidate loop:
- for each candidate container dir (`<container>/Documents`), build `<dir>/.sbx_rw`,
  `open(child, O_WRONLY|O_CREAT, 0600)` (close if >= 0), then `sbx_consume_own_readwrite(child)`;
- if that fails (or path truncates), fall back to the bare directory path;
- the comments above were rewritten to state the deny-rule root cause and the child-path requirement.

## Files (read only — do NOT modify anything)

- /root/gecko/docs/BRIEF-R21-ISSUE.md (this file)
- /tmp/sbxfix/r21.diff (the exact diff)
- /root/gecko/Gecko/kexploit/pe/sbx.m (lines ~490-680)
- /tmp/sbxfix/r20/container_ipsw.sb (ipsw-decompiled container rules; cite as C:<line>)
- /tmp/sbxfix/sandbox_decomp.c (decompiled Sandbox.kext; cite as D:<line>)
- /tmp/sbxfix/r20/ev.py, /tmp/sbxfix/r20/vm.py, /tmp/sbxfix/r20/q3.py

## Questions

Q1. Using the compiled rules (container_ipsw.sb or the rule text above), confirm that for class
    `com.apple.app-sandbox.read-write` a child path under `.../Documents` (e.g. `.../Documents/.sbx_rw`)
    is admitted by the allow rule and escapes EVERY deny rule for op file-issue-extension, while the
    bare `.../Documents` is denied. Check the other deny rules too (factorydata/apticket/etc.).
Q2. Confirm (cite D: lines) that the issue-time evaluated path is the resolved vnode path
    (so `.../Documents/` still matches the anchored `.../Documents$` deny regex) and that
    `.../Documents/.sbx_rw` evaluates as the literal child (no symlink/canonicalisation surprise).
Q3. Review /tmp/sbxfix/r21.diff line-by-line: PATH_MAX buffer math and snprintf truncation, fd open/close,
    candidate dedupe, `issued` flag, errno handling, logging, any UB/regression; is leaving `.sbx_rw`
    behind acceptable (is an unlink after consume safer or not)?
Q4. Any blocker left before commit → CI IPA build → device verification?

Reply with findings classified BLOCKER / MAJOR / MINOR / NIT, or `PASS — 0 findings`.
