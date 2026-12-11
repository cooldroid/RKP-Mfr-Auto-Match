// Property-area remap: per-process property value patching with zero hooks.
//
// Bionic maps the serialized property files (/dev/__properties__/...) into every
// process and serves all libc reads (__system_property_get / _read / _read_callback)
// from that mapping. Instead of hooking the readers — a resident PLT hook covers only
// the libraries it was registered for, and nothing loaded after the hook commit at all
// — we replace the pages of that mapping with a private copy (MAP_PRIVATE|MAP_FIXED at
// the same address) whose bytes are patched. Every reader in this process, present or
// future, whatever library or libc API it uses, then sees the patched value, while the
// property files themselves and every other process keep the real bytes.
//
// prop_info layout (bionic libc/system_properties/include/system_properties/prop_info.h,
// sizeof == 96):
//   offset 0: atomic uint32 serial
//   offset 4: char value[PROP_VALUE_MAX]  (inline for non-long values)
// serial packs the value length in its top byte since Android 12:
//   serial = (value_len << 24) | (counter + flags), kLongFlag = 1 << 16
// and __system_property_get() copies (serial >> 24) + 1 bytes, so a longer patched
// value needs the length byte patched up too, or reads come back truncated. Bionic
// before 12 has no length byte (only the counter): those readers copy up to the NUL we
// write, so the serial stays untouched there — it is only patched when the packed
// format is detected ((serial >> 24) == current length). Long (out-of-line) values
// (kLongFlag) are never patched: their bytes live at a relative offset elsewhere in
// the file, out of patching reach.
//
// Shared with tests/native: the standalone tester includes this same file, so what it
// validates is byte-identical to what the module runs.

#pragma once

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <unistd.h>

namespace prop_remap {

enum PropPatchStatus : uint8_t {
    PATCH_OK = 0,            // patched, verified by reading back
    PATCH_ALREADY = 1,       // already holds the target value, nothing to do
    PATCH_NO_PROP = 2,       // __system_property_find failed
    PATCH_NO_MAPPING = 3,    // no /dev/__properties__/ mapping contains the prop_info
    PATCH_LAYOUT_GUARD = 4,  // unexpected layout: long (out-of-line) value or bad capture
    PATCH_REMAP_FAIL = 5,    // mmap of the private copy failed
    PATCH_UNREAD_BACK = 6,   // read-back after patching returned something else
};

struct PropCapture {
    const char *value;  // for non-long read-only props: points into the mapped file, at prop_info + 4
    uint32_t serial;
};

inline void capture_callback(void *cookie, const char *, const char *value, uint32_t serial) {
    auto *c = static_cast<PropCapture *>(cookie);
    c->value = value;
    c->serial = serial;
}

// Property areas this process already replaced with private copies. Their /proc/self/maps
// lines are anonymous afterwards (no path), so props living in the same file can only be
// found again through this table.
struct RemappedRange {
    uintptr_t start;
    uintptr_t end;
};
inline RemappedRange g_remapped[8];
inline int g_remapped_n = 0;

inline bool private_range_containing(uintptr_t addr, uintptr_t *out_start, uintptr_t *out_end) {
    for (int i = 0; i < g_remapped_n; i++) {
        if (addr >= g_remapped[i].start && addr < g_remapped[i].end) {
            *out_start = g_remapped[i].start;
            *out_end = g_remapped[i].end;
            return true;
        }
    }
    return false;
}

// Find where addr (a prop_info pointer) is mapped: an already-remapped private range,
// or a /dev/__properties__/ line from /proc/self/maps. The file mapping shows up r--s;
// matched by path, not permissions. Line format: "lo-hi perms offset dev inode path"
// with 4 non-suppressed conversions (lo, hi, perms, path).
inline bool find_prop_area_mapping(uintptr_t addr, uintptr_t *out_start, uintptr_t *out_end) {
    if (private_range_containing(addr, out_start, out_end)) return true;
    FILE *fp = fopen("/proc/self/maps", "re");
    if (!fp) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        char path[256] = {0};
        if (sscanf(line, "%lx-%lx %7s %*lx %*x:%*x %*llu %255[^\n]", &lo, &hi, perms, path) == 4 &&
            addr >= lo && addr < hi && strncmp(path, "/dev/__properties__/", 20) == 0) {
            *out_start = lo;
            *out_end = hi;
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

// Patch `name` to hold `target` in this process only. Runs at Zygisk preAppSpecialize:
// the forked child is still single-threaded there, so no reader observes the brief
// window while the replacement pages are filled.
inline PropPatchStatus remap_prop_value(const char *name, const char *target) {
    if (!name || !target) return PATCH_NO_PROP;
    size_t target_len = strlen(target);
    if (target_len == 0 || target_len >= PROP_VALUE_MAX - 1) return PATCH_LAYOUT_GUARD;

    const prop_info *pi = __system_property_find(name);
    if (!pi) return PATCH_NO_PROP;

    // read-only props: bionic passes the pointer into the mapped file and the raw
    // serial, without copying (SystemProperties::ReadCallback)
    PropCapture cap{};
    __system_property_read_callback(pi, capture_callback, &cap);
    if (!cap.value) return PATCH_LAYOUT_GUARD;
    if (cap.serial & (1u << 16)) return PATCH_LAYOUT_GUARD;  // kLongFlag: out-of-line value

    // the value must be inline where the callback pointed: prop_info + 4
    uintptr_t value_off = reinterpret_cast<uintptr_t>(cap.value) - reinterpret_cast<uintptr_t>(pi);
    if (value_off != 4) return PATCH_LAYOUT_GUARD;

    size_t cur_len = strnlen(cap.value, PROP_VALUE_MAX);
    if (cur_len == target_len && memcmp(cap.value, target, target_len) == 0) return PATCH_ALREADY;

    uintptr_t pi_addr = reinterpret_cast<uintptr_t>(pi);
    uintptr_t map_start = 0, map_end = 0;
    bool from_private = private_range_containing(pi_addr, &map_start, &map_end);
    if (!from_private && !find_prop_area_mapping(pi_addr, &map_start, &map_end)) {
        return PATCH_NO_MAPPING;
    }
    size_t map_len = map_end - map_start;

    // Snapshot the whole mapping so every other prop in the file stays byte-identical
    // in the replacement copy.
    uint8_t *buf = static_cast<uint8_t *>(malloc(map_len));
    if (!buf) return PATCH_REMAP_FAIL;
    memcpy(buf, reinterpret_cast<const void *>(map_start), map_len);

    uint8_t *pi_buf = buf + (pi_addr - map_start);

    // new value + NUL: pre-12 bionic reads up to this NUL
    memcpy(pi_buf + value_off, target, target_len);
    pi_buf[value_off + target_len] = '\0';

    // patch the serial's length byte only when the packed format is detected, keeping
    // the counter and flag bits (low 24) byte-identical
    if ((cap.serial >> 24) == cur_len && (cap.serial >> 24) != target_len) {
        uint32_t serial = (cap.serial & 0x00ffffffu) | (static_cast<uint32_t>(target_len) << 24);
        memcpy(pi_buf, &serial, sizeof(serial));
    }

    // Replace the mapping with the private copy at the same address, so bionic's cached
    // prop_info/prop_area pointers keep resolving — now into our pages.
    void *ret = mmap(reinterpret_cast<void *>(map_start), map_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
    if (ret == MAP_FAILED) {
        free(buf);
        return PATCH_REMAP_FAIL;
    }
    memcpy(ret, buf, map_len);
    mprotect(ret, map_len, PROT_READ);
    free(buf);

    if (!from_private) {
        int cap_n = static_cast<int>(sizeof(g_remapped) / sizeof(g_remapped[0]));
        if (g_remapped_n < cap_n) {
            g_remapped[g_remapped_n].start = map_start;
            g_remapped[g_remapped_n].end = map_end;
            g_remapped_n++;
        }
    }

    char check[PROP_VALUE_MAX] = {0};
    int n = __system_property_get(name, check);
    if (n == static_cast<int>(target_len) && memcmp(check, target, target_len) == 0) return PATCH_OK;
    return PATCH_UNREAD_BACK;
}

}  // namespace prop_remap
