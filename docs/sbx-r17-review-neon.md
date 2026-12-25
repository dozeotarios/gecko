# Row 25 — Verification Pass 2 of 3

- **Q1 — Any BLOCKER / MAJOR / MINOR defects remaining? — No (0 findings)**
  - Re-verified `sbx.m`, `sbx.h`, and `vfs.m` (sandbox grant/teardown paths) end-to-end against `sandbox_decomp.c`, `{container,baseline,platform}.sb`, and `xnu-11215.41.3`. No defect requires a code change:
    - **Struct & MAC layout (`sbx.m:47-53,116-125,281-319`)**: `proc_ro.p_ucred` at `+0x20` (`X:bsd/sys/proc_ro.h:73-84`), `ucred.cr_label` at `+0x78` (`X:bsd/sys/ucred.h:146-176`), `label.l_perpolicy[MAC_MAX_SLOTS]` at `+0x08` with 3/4 iOS slots (`X:security/_label.h:75-89`, slot allocation `X:security/mac_base.c:690`). Unoccupied `MAC_LABEL_NULL_SLOT` (`~0l`, `X:security/_label.h:83`) wraps `sbx + 0x10` to `0xf` and is cleanly rejected by `K(addr)` in `sbrd` (`sbx.m:140-145`).
    - **Extension table & in-place rewrite (`sbx.m:183-275,333-443`)**: `ext_set` is `0xb0` bytes (9 class buckets `+0x00..+0x47`, 9 storage-class buckets `+0x48..+0x8f`, handle counter `+0x90`, rwlock `+0x98`, `D:42355-42376`). `struct extension` is `0x70` bytes (`D:43241`), so the 32-byte RMW at `ext + 0x38` (`+0x38..+0x57`) stays strictly in-bounds and preserves `+0x50..+0x57` (`has_id`, `storage_class`, `fsid`). The `smalloc` check validates `(magic & 0x7fffffff) == 0x73626f78` and `size == pathlen + 0x11` (`D:30721,30766-30777,30799-30804,43207`); teardown `sfree` reads only the header (`D:30830-30843,42525-42528`). Clearing `EXT_FLAG_EXACT` (`1 << 3`) with `path = "/\0"` and `pathlen = 1` matches every absolute path in `FUN_fffffff009fcfaf4` (`D:43773-43809`).
    - **Lane P & policy (`sbx.m:493-701`)**: `container.sb:708-764` + `_g14`/`_g15` (`container.sb:296-320`) admit `com.apple.app-sandbox.read-write` on `.../Documents`; `FUN_fffffff009faf05c` (`D:3240-3306`) resolves a missing `Documents` component against its existing container parent, confirming no `mkdir` is needed (`container.sb:10251-10276` denies creating `.../Documents`). `djb2 % 9` matches `D:43404-43415,43605-43616` (`"com.apple.app-sandbox.read-write"` -> bucket `0`, `""` -> `8`). Once rewritten, `container.sb:10` + `baseline.sb:4037-4046` grant `file-write*`, and `container.sb:609-618` admits `vfs_sandbox_grant` for arbitrary paths.
    - **`vfs.m` grants/teardown (`vfs.m:786-915,1476-1479`)**: Consistent lock order (`g_sandbox_issue_lock` -> `g_sandbox_grant_lock`), duplicate/OOM paths release handles before returning, and `vfs_release_sandbox_grants` retries and compacts failures in place so `vfs_deinit` refuses teardown until cleared.

- **Q2 — Anything NEW, or previously noted and still open?**
  - **Findings (BLOCKER / MAJOR / MINOR)**: `0` new, `0` previously open.
  - **Previously noted in Row 24 and still open (NIT / INFO, non-blocking)**:
    - **NIT 1 (`sbx.m:509`)**: Comment says `"class extensions"` for flag `0x8` -> `ENOTSUP` (`D:23380-23381`); `uVar17 != 0` is `"non-file extensions"` (types `1..6`).
    - **INFO 1 (`sbx.m:558-559,506-508`)**: Unsequenced `errno, strerror(errno)` in one log call at `sbx.m:559` (benign on Darwin for valid errnos); PID-extension `0x10000` -> `0x30000` is masked out by `& 0xfffc3fff` at `D:23583,23460`.
  - **NEW remarks (NIT / INFO only, non-blocking)**:
    - **NIT 2 (`sbx.h:20-21`)**: Declares `pid_t` parameters without `#include <sys/types.h>` (relies on callers pulling in `pid_t` before `"sbx.h"`, e.g. `sbx.m:10`, `vfs.m:8-15`).
    - **NIT 3 (`sbx.m:351-352`)**: Direct casts `*(uint64_t *)(w + 0x10)` / `*(uint32_t *)(w + 0x00)` on `uint8_t w[KRW_LEN]` instead of `memcpy` (safe on arm64 Clang, inconsistent with `rd64`/`rd32` at `sbx.m:171-181`).
    - **INFO 2 (`sbx.m:704-901`)**: Pre-existing unused legacy functions (`sbx_elevate` marked `// broken`, `sbx_gettoken` / `sbx_copytoken` using hardcoded `OFF_LABEL_SANDBOX = 0x10` and unguarded reads) remain untouched and uncalled by `sbx_run` or `vfs.m`.

VERDICT: PASS (0 findings)
