# SBX fix round 4 — builder report

- edits applied: 1.1–1.5 (sbx.m), 2.1–2.3 (fixture)
- non-matching OLD blocks: none — every OLD block matched exactly once in `/root/gecko/Gecko/kexploit/pe/sbx.m` (1.1–1.5) and `/tmp/sbxfix/hosttest/sbx_host_test.c` (2.1–2.3); no deviations, nothing else edited.
- block line count: 395 (`sbx_block.inc`, regenerated with the brief §3 snippet)

## Build + run

```
cd /tmp/sbxfix/hosttest && python3 - <<'EOF' ... EOF
cc -g -fsanitize=address,undefined -o sbx_host_test sbx_host_test.c && ./sbx_host_test; echo EXIT=$?
```

(Compile emits %llx/uint64_t format warnings only.)

Last 10 lines of harness output:

```
  ext 0xfffffff00000a500 type=2 flags=0x0
  ext 0xfffffff00000a100 file flags=0x0 pathlen=52 path="/private/var/mobi"
  ext 0xfffffff00000a200 file flags=0x20 pathlen=45 path="/private/var/mobi"
  types: file=2 mach=1 iokit=1 generic=0 other=0/0/0/0
bucket 0 node 0xfffffff000008200 class="com.apple.app-sandbox.read0"
  ext 0xfffffff00000a400 file flags=0x0 pathlen=4 path="/tmp"
  ext 0xfffffff00000a400: not rewritable
  types: file=1 mach=0 iokit=0 generic=0 other=0/0/0/0
rewrote 2 file extensions in place (2 recorded, cap 256)
escaped!
--- all checks passed
EXIT=0
```

EXIT code: **0**

## Confirmation

Nothing was committed.
