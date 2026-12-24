# Builder brief — SBX fix round 3 (exact mechanical edits)

Apply the 15 edits below to `/root/gecko/Gecko/kexploit/pe/sbx.m` in order. Each OLD
block appears exactly once in the file. Then regenerate the harness block, build and
run the harness. Do not edit anything else. Do not commit. Do not reason about the
changes; apply them verbatim.

## 1. sbx.m — 15 edits

### 1.1 sbrd gains a length parameter + new sbrd_str helper

OLD:
```
static bool sbrd(uint64_t addr, uint8_t *buf) {
    if (!addr || !K(addr) || !ds_isvalid(addr)) return false;
    if (!ds_isvalid(addr + KRW_LEN - 1)) return false;
    ds_kread(addr, buf, KRW_LEN);
    return true;
}
```
NEW:
```
// Reads exactly len bytes (1..KRW_LEN) into buf and zero-fills the rest of the
// KRW_LEN-byte buffer, so field reads past len return 0.
static bool sbrd(uint64_t addr, uint8_t *buf, size_t len) {
    if (!addr || !K(addr) || len == 0 || len > KRW_LEN) return false;
    if (!ds_isvalid(addr) || !ds_isvalid(addr + len - 1)) return false;
    memset(buf, 0, KRW_LEN);
    ds_kread(addr, buf, len);
    return true;
}

// Reads a C string of at most max-1 chars (out is NUL-terminated). Reads in
// 8-byte chunks and shrinks a chunk that would cross the end of mapped memory.
static size_t sbrd_str(uint64_t addr, char *out, size_t max) {
    size_t n = 0;
    if (max == 0) return 0;
    out[0] = 0;
    if (!addr || !K(addr) || max < 2) return 0;
    while (n + 1 < max) {
        size_t chunk = max - 1 - n;
        if (chunk > 8) chunk = 8;
        while (chunk && !ds_isvalid(addr + n + chunk - 1)) chunk--;
        if (!chunk) break;
        uint8_t tmp[KRW_LEN];
        if (!sbrd(addr + n, tmp, chunk)) break;
        for (size_t i = 0; i < chunk; i++) {
            if (tmp[i] == 0) { out[n] = 0; return n; }
            out[n++] = (char)tmp[i];
        }
    }
    out[n] = 0;
    return n;
}
```

### 1.2 read_ext: exact 0x20-byte read

OLD:
```
    return K(ext) && sbrd(ext + 0x30, f);
```
NEW:
```
    return K(ext) && sbrd(ext + 0x30, f, 0x20);
```

### 1.3 ext_sane: S() on the pointers; generic/other types are not sane

OLD:
```
static bool ext_sane(const uint8_t *f) {
    uint8_t type = f[OFF_EXT_TYPE - 0x30];
    uint64_t a = rd64(f, 0x10), b = rd64(f, 0x18);
    if (type > 6) return false;
    if (type == EXT_TYPE_FILE) return K(a) && b > 0 && b <= 0x1000;  // file: a = path, b = pathlen
    if (type == 1 || type == 2) return a == 0 && K(b);                // mach/iokit: +0x40 = 0, +0x48 = name ptr
    return true;                                                      // generic/other: no documented pointer fields
}
```
NEW:
```
static bool ext_sane(const uint8_t *f) {
    uint8_t type = f[OFF_EXT_TYPE - 0x30];
    uint64_t a = rd64(f, 0x10), b = rd64(f, 0x18);
    if (type > 6) return false;
    if (type == EXT_TYPE_FILE) return K(S(a)) && b > 0 && b <= 0x1000;  // file: a = path, b = pathlen
    if (type == 1 || type == 2) return a == 0 && K(S(b));               // mach/iokit: +0x40 = 0, +0x48 = name ptr
    return false;                                                       // generic/other: no documented layout
}
```

### 1.4 key_is_name: via sbrd_str (bounded read)

OLD:
```
static bool key_is_name(uint64_t key, char *out, size_t outsz) {
    uint8_t kb[KRW_LEN];
    if (!K(key) || !sbrd(key, kb)) return false;
    size_t n = 0;
    while (n < KRW_LEN && kb[n]) {
        if (kb[n] < 0x20 || kb[n] > 0x7e) return false;
        n++;
    }
    if (n == 0) return false;
    if (out && outsz) {
        size_t c = n < outsz - 1 ? n : outsz - 1;
        memcpy(out, kb, c);
        out[c] = 0;
    }
    return true;
}
```
NEW:
```
static bool key_is_name(uint64_t key, char *out, size_t outsz) {
    char kb[KRW_LEN];
    size_t n = sbrd_str(key, kb, sizeof(kb));
    if (n == 0) return false;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)kb[i] < 0x20 || (unsigned char)kb[i] > 0x7e) return false;
    }
    if (out && outsz) {
        size_t c = n < outsz - 1 ? n : outsz - 1;
        memcpy(out, kb, c);
        out[c] = 0;
    }
    return true;
}
```

### 1.5 path_prefix: via sbrd_str (bounded read)

OLD:
```
static void path_prefix(uint64_t path, char *out, size_t outsz) {
    uint8_t pb[KRW_LEN];
    size_t i, n = 0;
    out[0] = 0;
    if (!sbrd(path, pb)) return;
    for (i = 0; i < KRW_LEN && pb[i] && n + 1 < outsz; i++) {
        out[n++] = (pb[i] >= 0x20 && pb[i] < 0x7f) ? (char)pb[i] : '?';
    }
    out[n] = 0;
}
```
NEW:
```
static void path_prefix(uint64_t path, char *out, size_t outsz) {
    char pb[KRW_LEN];
    size_t i, n = 0;
    out[0] = 0;
    size_t len = sbrd_str(path, pb, sizeof(pb));
    for (i = 0; i < len && n + 1 < outsz; i++) {
        out[n++] = (pb[i] >= 0x20 && pb[i] < 0x7f) ? pb[i] : '?';
    }
    out[n] = 0;
}
```

### 1.6 score_ext_set: class buckets only, exact read lengths

OLD:
```
// Quick shape check of a candidate table: up to 4 nodes per bucket, 2 points for a
// sane head extension, 2 for a printable key (class buckets only).
static int score_ext_set(uint64_t ext_set, int *nodes_out, int *fileexts_out) {
    int score = 0, nodes = 0, fileexts = 0;
    for (int b = 0; b < N_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb)) continue;
        uint64_t node = S(rd64(hb, 0));
        for (int i = 0; i < 4 && K(node); i++) {
            uint8_t nb[KRW_LEN], fb[KRW_LEN];
            if (!sbrd(node, nb)) break;
            nodes++;
            uint64_t ext = S(rd64(nb, OFF_NODE_EXHEAD));
            if (K(ext)) score++;
            if (K(ext) && read_ext(ext, fb) && ext_sane(fb)) {
                score += 2;
                if (fb[OFF_EXT_TYPE - 0x30] == EXT_TYPE_FILE) fileexts++;
            }
            if (b < N_CLASS_BUCKETS) {
                if (key_is_name(S(rd64(nb, OFF_NODE_KEY)), NULL, 0)) score += 2;
            } else if (nb[OFF_NODE_KEY] < N_CLASS_BUCKETS) {
                score += 2;                                // esc key is a u8 storage-class index (0..8)
            }
            uint64_t next = rd64(nb, 0);
            if (!next) break;
            node = S(next);
        }
    }
    *nodes_out = nodes;
    *fileexts_out = fileexts;
    return score;
}
```
NEW:
```
// Quick shape check of a candidate table: walks the 9 class buckets (+0x00..+0x47),
// up to 4 nodes each; 2 points for a sane head extension, 2 for a printable class key.
static int score_ext_set(uint64_t ext_set, int *nodes_out, int *fileexts_out) {
    int score = 0, nodes = 0, fileexts = 0;
    for (int b = 0; b < N_CLASS_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb, 8)) continue;
        uint64_t node = S(rd64(hb, 0));
        for (int i = 0; i < 4 && K(node); i++) {
            uint8_t nb[KRW_LEN], fb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) break;
            nodes++;
            uint64_t ext = S(rd64(nb, OFF_NODE_EXHEAD));
            if (K(ext)) score++;
            if (K(ext) && read_ext(ext, fb) && ext_sane(fb)) {
                score += 2;
                if (fb[OFF_EXT_TYPE - 0x30] == EXT_TYPE_FILE) fileexts++;
            }
            if (key_is_name(S(rd64(nb, OFF_NODE_KEY)), NULL, 0)) score += 2;
            uint64_t next = rd64(nb, 0);
            if (!next) break;
            node = S(next);
        }
    }
    *nodes_out = nodes;
    *fileexts_out = fileexts;
    return score;
}
```

### 1.7 find_sandbox: exact 8-byte read for ucred label ptr

OLD:
```
            if (!sbrd(cand + OFF_UCRED_CR_LABEL, lb)) continue;
```
NEW:
```
            if (!sbrd(cand + OFF_UCRED_CR_LABEL, lb, 8)) continue;
```

### 1.8 find_sandbox: exact 8-byte read for slot pointer

OLD:
```
                if (!sbrd(label + 0x8 + slot * 8, sb)) continue;
```
NEW:
```
                if (!sbrd(label + 0x8 + slot * 8, sb, 8)) continue;
```

### 1.9 find_sandbox: exact 8-byte read for sandbox ext_set ptr

OLD:
```
                if (!K(sbx) || !sbrd(sbx + OFF_SANDBOX_EXT_SET, eb)) continue;
```
NEW:
```
                if (!K(sbx) || !sbrd(sbx + OFF_SANDBOX_EXT_SET, eb, 8)) continue;
```

### 1.10 rewrite_file_ext: S(path), exact reads, window read before any write

OLD:
```
static bool rewrite_file_ext(uint64_t ext, struct fileext *rec) {
    uint8_t f[KRW_LEN], pb[KRW_LEN], w[KRW_LEN];
    if (!read_ext(ext, f) || f[OFF_EXT_TYPE - 0x30] != EXT_TYPE_FILE) return false;
    uint64_t path = rd64(f, 0x10), pathlen = rd64(f, 0x18);
    if (!K(path) || !ds_isvalid(path) || pathlen == 0 || pathlen > 0x1000) return false;
    if (pathlen + 1 < KRW_LEN) return false;            // 32-byte write needs 32 usable bytes
    if (!sbrd(path, pb)) return false;

    pb[0] = '/';
    pb[1] = 0;
    ds_kwrite(path, pb, KRW_LEN);                       // 32-byte RMW, rest of the chunk unchanged
    // path first, then length: a concurrent eval sees at worst a non-matching pair.

    if (!sbrd(ext + 0x38, w)) return false;             // window +0x38..+0x57: flags, path, pathlen, has_id, storage_class, id
    *(uint64_t *)(w + 0x10) = 1;                        // pathlen (ext+0x48) = 1
    *(uint32_t *)(w + 0x00) &= ~EXT_FLAG_EXACT;         // flags (ext+0x38): force prefix matching
    ds_kwrite(ext + 0x38, w, KRW_LEN);
```
NEW:
```
static bool rewrite_file_ext(uint64_t ext, struct fileext *rec) {
    uint8_t f[KRW_LEN], pb[KRW_LEN], w[KRW_LEN];
    if (!read_ext(ext, f) || f[OFF_EXT_TYPE - 0x30] != EXT_TYPE_FILE) return false;
    uint64_t path = S(rd64(f, 0x10)), pathlen = rd64(f, 0x18);
    if (!K(path) || !ds_isvalid(path) || pathlen == 0 || pathlen > 0x1000) return false;
    if (pathlen + 1 < KRW_LEN) return false;            // 32-byte write needs 32 usable bytes
    if (!sbrd(path, pb, KRW_LEN)) return false;
    if (!sbrd(ext + 0x38, w, KRW_LEN)) return false;   // window +0x38..+0x57: flags, path, pathlen, has_id, storage_class, id

    pb[0] = '/';
    pb[1] = 0;
    ds_kwrite(path, pb, KRW_LEN);                       // 32-byte RMW, rest of the chunk unchanged
    // path first, then length: a concurrent eval sees at worst a non-matching pair.

    *(uint64_t *)(w + 0x10) = 1;                        // pathlen (ext+0x48) = 1
    *(uint32_t *)(w + 0x00) &= ~EXT_FLAG_EXACT;         // flags (ext+0x38): force prefix matching
    ds_kwrite(ext + 0x38, w, KRW_LEN);
```

### 1.11 rewrite_table: comment says 9 class buckets; hb read len 8

OLD:
```
// Walks all 18 buckets, every node chain and every extension chain and rewrites
// file extensions in place. Nothing is renamed, inserted or re-linked: the kext's
// extension-set teardown frees node->key and each node exactly once, so LARA's
// rename-into-path-buffer + bucket fill would have panicked on process exit.
static int rewrite_table(uint64_t ext_set, struct fileext *recs, int *nrec, int max_log_nodes) {
    int rewritten = 0, nodes = 0, logged = 0;

    for (int b = 0; b < N_CLASS_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb)) {
```
NEW:
```
// Walks the 9 class buckets (+0x00..+0x47), every node chain in them and every
// extension chain (class-bucket chains link via +0x00) and rewrites file
// extensions in place. Every extension_add entry is reachable from these
// buckets: the class name hashes to the same bucket that insertion used.
// Nothing is renamed, inserted or re-linked: the kext's extension-set teardown
// frees node->key and each node exactly once, so LARA's rename-into-path-buffer
// + bucket fill would have panicked on process exit.
static int rewrite_table(uint64_t ext_set, struct fileext *recs, int *nrec, int max_log_nodes) {
    int rewritten = 0, nodes = 0, logged = 0;

    for (int b = 0; b < N_CLASS_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb, 8)) {
```

### 1.12 rewrite_table: node read len 0x18; drop the dead else branch

OLD:
```
            uint8_t nb[KRW_LEN];
            if (!sbrd(node, nb)) break;
            nodes++;

            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            if (b < N_CLASS_BUCKETS) key_is_name(keyp, key, sizeof(key));
            else snprintf(key, sizeof(key), "storage-class#%llu", (unsigned long long)(keyp & 0xff));
```
NEW:
```
            uint8_t nb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) break;
            nodes++;

            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            key_is_name(keyp, key, sizeof(key));
```

### 1.13 rewrite_table: ext chain link read len 8

OLD:
```
                if (!sbrd(ext, xb)) break;              // class-bucket chain: next @0x00
```
NEW:
```
                if (!sbrd(ext, xb, 8)) break;           // class-bucket chain: next @0x00
```

### 1.14 rewrite_table: S() on the path pointer in the log line

OLD:
```
                        path_prefix(rd64(f, 0x10), pfx, sizeof(pfx));
```
NEW:
```
                        path_prefix(S(rd64(f, 0x10)), pfx, sizeof(pfx));
```

### 1.15 sbx_escape: log lines accurate under the record cap

OLD:
```
    sbx_log("rewrote %d of %d file extensions in place", rewritten, nrec);
    if (rewritten == 0) {
        sbx_log("nothing to rewrite: this process holds no file extensions in its table");
        return -1;
    }
```
NEW:
```
    sbx_log("rewrote %d file extensions in place (%d recorded, cap %d)", rewritten, nrec, MAX_FILEEXTS);
    if (rewritten == 0) {
        sbx_log("nothing to rewrite: this process holds no rewritable file extension (none, or pathlen+1 < 32)");
        return -1;
    }
```

## 2. Regenerate /tmp/sbxfix/hosttest/sbx_block.inc

```
python3 - <<'EOF'
src=open('/root/gecko/Gecko/kexploit/pe/sbx.m').read().splitlines()
s=[i for i,l in enumerate(src) if 'Sandbox.kext 2401.40.25.0.0' in l][0]
while not src[s].startswith('// ---'): s-=1
e=[i for i,l in enumerate(src) if l.startswith('// broken')][0]
open('/tmp/sbxfix/hosttest/sbx_block.inc','w').write('\n'.join(src[s:e])+'\n')
print('block lines', e-s)
EOF
```

## 3. Build and run the host harness (unchanged source)

```
cd /tmp/sbxfix/hosttest && cc -g -fsanitize=address,undefined -o sbx_host_test sbx_host_test.c && ./sbx_host_test; echo EXIT=$?
```

Expect `--- all checks passed` and `EXIT=0`. Compiler prints %llx/uint64_t format
warnings only.

## 4. Write the builder report

Write `/root/gecko/docs/sbx-fix-round3-builder.md` with:
- `edits applied: 1.1 .. 1.15`
- whether any OLD block did not match exactly once (list them), else `non-matching: none`
- the build command, the last 10 lines of run output, and the EXIT code
- confirmation nothing was committed
