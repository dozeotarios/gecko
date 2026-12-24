# SBX fix round 2 — builder report

- edits applied: 1.1 .. 1.7, harness 1..14
- Files touched (verbatim per `docs/BRIEF-SBX-FIX-ROUND2.md`, nothing else, no commit):
  - `/root/gecko/Gecko/kexploit/pe/sbx.m` — edits 1.1–1.7 (1.6 contains two OLD/NEW blocks)
  - `/tmp/sbxfix/hosttest/sbx_block.inc` — regenerated with the brief's exact python snippet (353 lines)
  - `/tmp/sbxfix/hosttest/sbx_host_test.c` — replacements 1–14 (13 is the insertion after `puts("--- write-set ok");`, before the `// 3. sbx_escape end to end` block)

## Build + run

Command (per brief §4):

```
cd /tmp/sbxfix/hosttest && cc -g -fsanitize=address,undefined -o sbx_host_test sbx_host_test.c && ./sbx_host_test; echo EXIT=$?
```

Output tail (last 10 lines, run output; compile emits pre-existing `%llx`/`uint64_t` format warnings only):

```
  ext 0xfffffff00000a200 file flags=0x20 pathlen=45 path="/private/var/mobi"
  types: file=2 mach=1 iokit=1 generic=0 other=0/0/0/0
bucket 0 node 0xfffffff000008200 class="com.apple.app-sandbox.read"
  ext 0xfffffff00000a400 file flags=0x0 pathlen=4 path="/tmp"
  ext 0xfffffff00000a400: not rewritable
  types: file=1 mach=0 iokit=0 generic=0 other=0/0/0/0
rewrote 2 of 2 file extensions in place
escaped!
--- all checks passed
EXIT=0
```

EXIT code: **0** (ends with `--- all checks passed`).

## Non-matching lines

None. Every OLD block matched exactly once in `sbx.m` (8 replacement blocks across 1.1–1.7) and every OLD string matched exactly once in `sbx_host_test.c` (items 1–14); no deviations, no extra edits. Nothing was committed.
