# BRIEF — Fix "Sandbox escape setup failed" (DarkSword SBX stage)

Device: iPhone 11 (A13), iOS 18.1.1, stock (no jailbreak), paid dev cert via Sideloadly.
Repo: /root/gecko (fork of re4/Gecko, remote origin = github.com/dozeotarios/gecko, branch main, clean at 0b4ad40).

## Observed failure
On device, tapping "Arm Engine (DS + SBX + VFS)":
1. DS (DarkSword kernel primitive) SUCCEEDS — offsets initialize:
   TASK_TNEXT_OFFSET 0x50, THREAD_MUPCB_OFFSET 0xb8, PROC_PID_OFFSET 0x28, t1sz_boot 0x19.
2. SBX stage FAILS — "Sandbox escape setup failed." raised at
   Gecko/classes/GeckoManager.swift:318 (`sbxescape { success in ... }` callback returns false).
3. VFS never runs.

Chain code path: GeckoManager.prepareExploitForAppAction → prepareSandboxForAppAction → sbxescape
(kexploit subsystem in Gecko/kexploit/: darksword.m, TaskRop/, pe/, offsets.m, proc_walk_control.m,
persistence.m, utils.m).

## Rows (do in order, one artifact per row)

1. DIAGNOSE — trace why sbxescape's completion returns false on A13 / iOS 18.1.1 after a
   successful DS stage. Check: sandbox-escape primitives in darksword.m / TaskRop, the
   task->port / task_for_pid style handoff, entitlement gaps (get-task-allow, platform
   application), and whether 18.1.1 changed any struct offsets used by SBX (compare offsets.m
   against 18.1 kernel data). Write findings to /root/gecko/docs/sbx-fix-report.md (root cause,
   file:line evidence).
2. FIX — implement the smallest correct change in Gecko/kexploit/ (or its caller). Keep the
   DS stage untouched. Senior-dev comments on changed code, short. Record the diff summary in
   sbx-fix-report.md.
3. BUILD & HANDOFF — Linux box cannot build iOS; push the fix to origin/main and trigger the
   GitHub Actions IPA build. Report the workflow run URL + artifact name in sbx-fix-report.md.
   (CI runners: macos-26 default; macos-15-intel fallback exists — see recent commits.)

## Rules
- Artifact on disk every turn: /root/gecko/docs/sbx-fix-report.md (append per row).
- Do not reformat untouched code. Do not touch CI runner choice unless the build fails there.
- The phone stays stock iOS 18.1.1 — nothing may require a jailbreak or reboot beyond normal.
