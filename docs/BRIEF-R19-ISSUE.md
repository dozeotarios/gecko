# BRIEF R19 — why does sandbox_extension_issue_file return EPERM? (investigation only)

Our app (on our own device: iPhone12,1, iOS 18.1.1 22B91, Sandbox.kext 2401.40.25.0.0)
calls

    sandbox_extension_issue_file("com.apple.app-sandbox.read-write",
        "/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D/Documents", 0)

and gets NULL with errno=1 (EPERM). That single call failing is why the "own read-write
extension" lane (lane P) is not applied and the sandbox stage fails.

## Facts

- Device log: `/tmp/sbxfix/r19_device.txt`
- The asking process's sandbox was found at label slot 1 (slot 0 reads empty):
  sandbox 0xffffffdceed4f520, ext_set 0xffffffdfef2be5c0.
- Its extension set holds exactly two class nodes (bucket = 32-bit djb2 % 9):
  - bucket 4 `com.apple.sandbox.executable`, one file ext, flags=0, pathlen=89,
    path = `/private/var/containers/Bundle/Application/2AD72715-1DE2-467B-B29F-A89F3B256908/Gecko.app`
  - bucket 6 `com.apple.sandbox.container`, one file ext, flags=0, pathlen=84,
    path = `/private/var/mobile/Containers/Data/Application/5A36EB53-A6BC-41B3-B8AF-034F3E52D54D`
  - no `com.apple.app-sandbox.read-write` node exists.
- Earlier offline evaluation of the profile text (container.sb:602, `(allow file-issue-extension ...)`,
  container branch through `_g15`) says the call should be allowed.
- Relevant files:
  - `/tmp/sbxfix/sandbox_decomp.c` — Ghidra decompile, Sandbox.kext 2401.40.25.0.0 (cite D:<line>)
  - `/tmp/sbxfix/sbdec/container.sb`, `baseline.sb`, `platform.sb` — decoded profile text
  - `/tmp/sbxfix/xnu/xnu-11215.41.3` — xnu source tree (cite X:<file:line>)
  - `/tmp/sbxfix/pe/sbx.m`, `pe/sbx.h` — our sandbox stage source
  - `/root/gecko/docs/sbx-fix-report.md` §1.7 — Sandbox.kext structure/function map
  - `/root/gecko/docs/sbx-r11-neon.md`, `sbx-r12-review-neon.md` — earlier issue-path analysis
  - `/tmp/sbxfix/ops.txt` — operation table order (line 15 = file-issue-extension = op 0x0e)

## Questions

1. Trace Sandbox.kext's evaluation of this `file-issue-extension` request (op 0x0e) from the
   syscall entry through to the allow/deny decision. With the facts above, which check can
   fail and return deny?
2. Which sandbox / extension set does the `(extension "…")` filter consult, and which label
   slot is used? Note `FUN_9faf8c4` calls `func_0xfffffff0085ab994(param, 0)` with a literal
   `0` second argument (D:); is that a label-slot lookup, and is slot 0 the wrong one at eval
   time while the device shows the sandbox at slot 1?
3. How are deny/allow decisions combined across platform.sb, baseline.sb and container.sb for
   this operation (first match / deny wins / last match)? Can `baseline.sb:1245`
   `(deny file-issue-extension)`, `container.sb:1728` or `platform.sb:10855` deny the request?
4. Are `${HOME}` / `${FRONT_USER_HOME}` resolved to the expected values for this process?
   Any other reason the `(_g15 "")` branch could be false?
5. Give the single most likely root cause and a cheap next check (no code change).

## Rules

- Investigation only — do NOT edit any file except the report you write.
- Write your report to `/root/gecko/docs/sbx-r19-glm.md`.
- End with `CAUSE: <one sentence>`.
- Reply to the prompt with 3 lines: verdict + cause.
