// Standalone tester for the property remap machinery. It includes the exact header
// the Zygisk module builds with (zygisk/jni/prop_remap.hpp), so the tested code is
// byte-identical to the production code.
//
// No root needed: it only patches its own process's view of the property area; the
// property files themselves and every other process are never touched.

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/system_properties.h>

#include "prop_remap.hpp"

static int g_fails = 0;

static void check(int n, const char *what, bool ok) {
    printf("check %d (%-44s): %s\n", n, what, ok ? "ok" : "FAIL");
    if (!ok) g_fails++;
}

static uint32_t serial_of(const char *name) {
    const prop_info *pi = __system_property_find(name);
    if (!pi) return 0;
    prop_remap::PropCapture cap{};
    __system_property_read_callback(pi, prop_remap::capture_callback, &cap);
    return cap.serial;
}

// The replaced mapping is anonymous: read-only private, no shared 's'.
static bool maps_line_private(uintptr_t start, uintptr_t end) {
    FILE *fp = fopen("/proc/self/maps", "re");
    if (!fp) return false;
    char line[512];
    bool priv = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) == 3 && lo == start && hi == end) {
            priv = (strchr(perms, 's') == nullptr && strchr(perms, 'r') != nullptr);
            break;
        }
    }
    fclose(fp);
    return priv;
}

int main() {
    const char *PROP = "ro.product.manufacturer";
    const char *NEIGHBOR = "ro.product.model";
    const char *SENTINEL = "RkpIsCoolCorpX";

    char orig[PROP_VALUE_MAX] = {0};
    if (__system_property_get(PROP, orig) <= 0) {
        printf("FAIL: %s is unreadable\n", PROP);
        return 1;
    }
    char orig_model[PROP_VALUE_MAX] = {0};
    __system_property_get(NEIGHBOR, orig_model);
    uint32_t serial0 = serial_of(PROP);
    const prop_info *pi0 = __system_property_find(PROP);
    if (!pi0) {
        printf("FAIL: %s not found\n", PROP);
        return 1;
    }
    printf("device: %s=%s %s=%s\n", PROP, orig, NEIGHBOR, orig_model);

    check(1, "remap to the same value reports already",
          prop_remap::remap_prop_value(PROP, orig) == prop_remap::PATCH_ALREADY);

    check(2, "remap to a longer value reports ok",
          prop_remap::remap_prop_value(PROP, SENTINEL) == prop_remap::PATCH_OK);

    {
        char got[PROP_VALUE_MAX] = {0};
        int n = __system_property_get(PROP, got);
        // full-length compare: this is exactly the Android 12+ trap — a missing serial
        // length patch makes this read come back truncated
        check(3, "libc read-back returns the full new value",
              n == static_cast<int>(strlen(SENTINEL)) && strcmp(got, SENTINEL) == 0);
    }

    {
        uint32_t serial1 = serial_of(PROP);
        check(4, "serial counter/flags (low 24 bits) preserved",
              (serial1 & 0x00ffffffu) == (serial0 & 0x00ffffffu));
    }

    {
        uintptr_t s = 0, e = 0;
        bool ok = prop_remap::find_prop_area_mapping(reinterpret_cast<uintptr_t>(pi0), &s, &e) &&
                  maps_line_private(s, e);
        check(5, "the area mapping is now private (no shared flag)", ok);
    }

    {
        char now[PROP_VALUE_MAX] = {0};
        __system_property_get(NEIGHBOR, now);
        check(6, "neighbor property untouched", strcmp(now, orig_model) == 0);
    }

    {
        bool ok = prop_remap::remap_prop_value(PROP, orig) == prop_remap::PATCH_OK;
        char got[PROP_VALUE_MAX] = {0};
        __system_property_get(PROP, got);
        check(7, "round-trip back to the original value", ok && strcmp(got, orig) == 0);
    }

    if (g_fails == 0) {
        printf("ALL CHECKS PASSED\n");
        return 0;
    }
    printf("%d CHECK(S) FAILED\n", g_fails);
    return 1;
}
