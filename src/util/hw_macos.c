/*
 * hw_macos.c -- the macOS hardware-fingerprint reader.
 *
 * IOKit and CoreFoundation are called directly (system frameworks, so no
 * package dependency), and every native object is released on every path. This
 * file and nothing else touches those frameworks.
 */
#include "util/hw_internal.h"

#if defined(__APPLE__)

#include <TargetConditionals.h>

#if TARGET_OS_OSX

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <string.h>

#include "tamga_mem.h"

/* kIOMainPortDefault replaced kIOMasterPortDefault in macOS 12. Both are the
 * default Mach port, i.e. zero. */
#if defined(MAC_OS_VERSION_12_0) && (__MAC_OS_X_VERSION_MIN_REQUIRED >= MAC_OS_VERSION_12_0)
#define TAMGA_HW_IO_PORT kIOMainPortDefault
#else
#define TAMGA_HW_IO_PORT ((mach_port_t)0)
#endif

/*
 * Reads one string property of IOPlatformExpertDevice and normalises it.
 * `property` is a NUL-terminated key such as "IOPlatformUUID".
 */
static tamga_hw_reason tamga_hw_macos_property(const char *property, TamgaHwValueKind kind,
                                               TamgaHwValue *out) {
    unsigned char *raw;
    CFIndex capacity;
    tamga_hw_reason reason;
    io_service_t service;
    CFStringRef key;
    CFTypeRef value;
    CFIndex length;
    CFIndex converted;
    CFIndex used = 0;

    /* SAFETY: IOServiceMatching returns a +1 dictionary that
     * IOServiceGetMatchingService consumes whether or not it finds anything, so
     * it is not released here. */
    service =
        IOServiceGetMatchingService(TAMGA_HW_IO_PORT, IOServiceMatching("IOPlatformExpertDevice"));
    if (service == 0) {
        return TAMGA_HW_REASON_MISSING;
    }

    key = CFStringCreateWithCString(kCFAllocatorDefault, property, kCFStringEncodingUTF8);
    if (key == NULL) {
        IOObjectRelease(service);
        return TAMGA_HW_REASON_IO_ERROR;
    }
    /* SAFETY: `service` is a live io_service_t and `key` a live CFString; the
     * result is a +1 CF object (or NULL) that is released below. */
    value = IORegistryEntryCreateCFProperty(service, key, kCFAllocatorDefault, 0);
    CFRelease(key);
    IOObjectRelease(service);
    if (value == NULL) {
        return TAMGA_HW_REASON_MISSING;
    }
    if (CFGetTypeID(value) != CFStringGetTypeID()) {
        CFRelease(value);
        return TAMGA_HW_REASON_MISSING;
    }

    /* The bytes are taken with their exact length, never as a C string: a CF
     * string may hold U+0000, and strlen() on the converted text would silently
     * truncate there and read a different, shorter value. The NUL stays in the
     * bytes, where normalisation rejects it as `missing`. The buffer is sized for
     * the worst case UTF-8 of this very string, so no length turns into an error
     * of its own.
     *
     * SAFETY: `raw` is `capacity` bytes and that capacity is what is passed;
     * CFStringGetBytes writes at most that many and reports how many it used.
     * With no loss byte it stops at a character it cannot encode, and the
     * converted count then differs from the length, which is checked. */
    length = CFStringGetLength((CFStringRef)value);
    capacity = CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8);
    if (capacity < 0 || capacity == kCFNotFound) {
        CFRelease(value);
        return TAMGA_HW_REASON_MISSING;
    }
    raw = (unsigned char *)tamga_malloc((size_t)capacity + 1u);
    if (raw == NULL) {
        CFRelease(value);
        memset(out, 0, sizeof(*out));
        out->oom = true;
        return TAMGA_HW_REASON_IO_ERROR;
    }
    converted = CFStringGetBytes((CFStringRef)value, CFRangeMake(0, length), kCFStringEncodingUTF8,
                                 0, false, raw, capacity, &used);
    CFRelease(value);
    if (converted != length || used < 0) {
        tamga_secure_free(raw, (size_t)capacity + 1u);
        return TAMGA_HW_REASON_MISSING;
    }
    reason = tamga_hw_normalise(kind, raw, (size_t)used, out);
    tamga_secure_free(raw, (size_t)capacity + 1u);
    return reason;
}

tamga_hw_reason tamga_hw_macos_read(tamga_hw_source source, TamgaHwValue *out) {
    memset(out, 0, sizeof(*out));
    switch (source) {
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
        return tamga_hw_macos_property("IOPlatformUUID", TAMGA_HW_KIND_UUID_TEXT, out);
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
        return tamga_hw_macos_property("IOPlatformSerialNumber", TAMGA_HW_KIND_SERIAL, out);
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
    default:
        return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
    }
}

#endif /* TARGET_OS_OSX */
#endif /* __APPLE__ */
