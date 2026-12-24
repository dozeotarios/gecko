# Builder brief — SBX fix round 5 (exact mechanical edits)

Apply the 3 edits below to `/root/gecko/Gecko/kexploit/pe/sbx.m` in order. Each OLD
block appears exactly once. Then regenerate the harness include, build, run. Do not
edit anything else. Do not commit. Apply verbatim.

## 1. sbx.m — 3 edits

### 1.1 replace key_is_name with streaming key_bucket (accepts empty names and any length)

OLD:
```
// Class-bucket keys are printable C strings; a wrong table fails this on its first node.
static bool key_is_name(uint64_t key, char *out, size_t outsz) {
    char kb[64];
    size_t n = sbrd_str(key, kb, sizeof(kb));
    if (n == 0 || n >= sizeof(kb) - 1) return false;   // empty or longer than the buffer: rejected, not truncated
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

NEW:
```
// Reads the class name at key (printable ASCII C string of any length, empty
// included) into out for display and returns the bucket its hash selects:
// extension_add indexes a class name by djb2(name) % 9 (empty name -> bucket 8).
// Returns -1 when the pointer is unmapped or a byte is not printable ASCII.
static int key_bucket(uint64_t key, char *out, size_t outsz) {
    uint32_t h = 0x1505;
    size_t n = 0;
    if (out && outsz) out[0] = 0;
    if (!key || !K(key) || !ds_isvalid(key)) return -1;
    for (;;) {
        uint8_t tmp[KRW_LEN];
        size_t chunk = 8;
        while (chunk && !ds_isvalid(key + n + chunk - 1)) chunk--;
        if (!chunk || !sbrd(key + n, tmp, chunk)) return -1;
        for (size_t i = 0; i < chunk; i++) {
            unsigned char c = tmp[i];
            if (c == 0) {
                if (out && outsz && n < outsz) out[n] = 0;
                return (int)(h % N_CLASS_BUCKETS);
            }
            if (c < 0x20 || c > 0x7e) return -1;
            h = h * 0x21 + c;
            if (out && outsz && n + 1 < outsz) out[n] = (char)c;
            n++;
        }
    }
}
```

### 1.2 score_ext_set: use key_bucket; disqualify unreadable buckets and non-kernel links

OLD:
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

NEW:
```
// Quick shape check of a candidate table: walks the 9 class buckets (+0x00..+0x47),
// up to 4 nodes each. Every bucket must be readable and every link a kernel
// pointer; a node qualifies only if its key is a printable class name that hashes
// into that bucket (extension_add: djb2(name) % 9). Any other shape disqualifies
// the whole candidate. 2 points per qualifying node, 2 more for a sane head
// extension.
static int score_ext_set(uint64_t ext_set, int *nodes_out, int *fileexts_out) {
    int score = 0, nodes = 0, fileexts = 0;
    for (int b = 0; b < N_CLASS_BUCKETS; b++) {
        uint8_t hb[KRW_LEN];
        if (!sbrd(ext_set + b * 8, hb, 8)) return 0;
        uint64_t raw = rd64(hb, 0), node = S(raw);
        if (raw && !K(node)) return 0;
        for (int i = 0; i < 4 && K(node); i++) {
            uint8_t nb[KRW_LEN], fb[KRW_LEN];
            if (!sbrd(node, nb, 0x18)) return 0;
            char name[48];
            int hb2 = key_bucket(S(rd64(nb, OFF_NODE_KEY)), name, sizeof(name));
            if (hb2 < 0 || hb2 != b) return 0;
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
            if (!K(node)) return 0;
        }
    }
    *nodes_out = nodes;
    *fileexts_out = fileexts;
    return score;
}
```

### 1.3 rewrite_table: use key_bucket

OLD:
```
            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            if (!key_is_name(keyp, key, sizeof(key))) {   // not a class-bucket node: skip, keep walking
                if (!next_node) break;
                node = S(next_node);
                continue;
            }
```

NEW:
```
            char key[40] = "?";
            uint64_t keyp = S(rd64(nb, OFF_NODE_KEY));
            int kbucket = key_bucket(keyp, key, sizeof(key));
            if (kbucket < 0 || kbucket != b) {   // not a class-bucket node: skip, keep walking
                if (!next_node) break;
                node = S(next_node);
                continue;
            }
```

## 2. Regenerate the include, build, run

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

## 3. Write /root/gecko/docs/sbx-fix-round5-builder.md

Record: edits applied (1.1–1.3), any non-matching OLD blocks, block line count, the last
10 lines of harness output, the EXIT code. Do not commit.
