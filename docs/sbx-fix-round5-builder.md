# SBX fix round 5 — builder report

Source brief: `/root/gecko/docs/BRIEF-SBX-FIX-ROUND5.md`
Target file edited: `/root/gecko/Gecko/kexploit/pe/sbx.m`
Include regenerated: `/tmp/sbxfix/hosttest/sbx_block.inc` (404 lines)

## Edits applied (all three OLD blocks matched exactly once each; 0 non-matching blocks)

- **1.1** — Replaced `key_is_name` (name-validation helper) with `key_bucket`: reads the class-name C string at `key` through the existing `sbrd`/`ds_isvalid` primitives (8-byte chunks, page-validity walk), returns `djb2(name) % N_CLASS_BUCKETS` (empty name → bucket 8) while accumulating into `h`, returning `-1` on unmapped/non-printable input; `?`-fill of `out` preserved.
- **1.2** — `score_ext_set`: now reads the raw bucket head (`raw = rd64(hb,0)`, `node = S(raw)`), fails the candidate (`return 0`) when the bucket read fails or `raw != 0 && !K(node)`; per node calls `key_bucket`, requiring `hb2 == b` (hash-into-bucket, as `sandbox_extension_add` does); link advance guard retained.
- **1.3** — Dump walk: `key_bucket` result checked as `kbucket < 0 || kbucket != b` → node skipped (walk continues), matching the scoring semantics.

## Regeneration (brief section 2 verbatim)

`sbx_block.inc` regenerated from the edited `sbx.m`: **404 lines**.

## Harness build & run (brief section 3)

```
cd /tmp/sbxfix/hosttest && cc -g -fsanitize=address,undefined -o sbx_host_test sbx_host_test.c && ./sbx_host_test
```

Build: clean (no compiler output). Run: **EXIT=0** under ASan+UBSan (no sanitizer reports).
Output tail (last 10 non-empty lines):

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
```

## Confirmation

No commit made (working tree left as-is per brief §3). Done.
