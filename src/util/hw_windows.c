/*
 * hw_windows.c -- the Windows hardware-fingerprint reader.
 *
 * Win32 calls only: no WMI, no `wmic`, no PowerShell, no process of any kind.
 * Everything the firmware or a driver hands back is treated as untrusted
 * bytes -- sizes are checked against the buffer actually received before any
 * offset is followed. This file and nothing else touches those APIs.
 *
 * Needs no administrator rights: the disk handles are opened with access 0
 * (enough for the IOCTLs below), and the SMBIOS table, the adapter list and
 * the registry value are readable by any user.
 */
#include "util/hw_internal.h"

#if defined(_WIN32)

/*
 * One include per block, in this order: <winsock2.h> has to come before
 * <windows.h> (which would otherwise pull in the old <winsock.h> and clash with
 * it), and <iphlpapi.h> needs both. A blank line between them is what keeps
 * clang-format from sorting them alphabetically (IncludeBlocks: Preserve), which
 * would put <iphlpapi.h> first and break the build.
 */
#include <winsock2.h>

#include <ws2tcpip.h>

#include <windows.h>

#include <iphlpapi.h>

#include <winioctl.h>

#include <stddef.h>
#include <string.h>
#include <wchar.h>

#include "tamga_mem.h"

/* 'RSMB', the raw SMBIOS firmware table provider. */
#define TAMGA_HW_RSMB 0x52534D42u
/* SMBIOS tables are tens of kilobytes; this only bounds a lying driver. */
#define TAMGA_HW_MAX_SMBIOS (1024u * 1024u)
#define TAMGA_HW_MAX_EXTENTS 64u
/* The extents buffer in 8-byte units, rounded up, with the count header. */
#define TAMGA_HW_EXTENTS_QWORDS                                                                    \
    ((sizeof(DWORD64) + TAMGA_HW_MAX_EXTENTS * sizeof(DISK_EXTENT)) / sizeof(DWORD64) + 1u)
#define TAMGA_HW_MAX_ADAPTER_BYTES (4u * 1024u * 1024u)
#define TAMGA_HW_MAX_ADAPTERS 4096u
#define TAMGA_HW_STORAGE_BUF 4096u
/* STORAGE_DEVICE_DESCRIPTOR up to and including RawPropertiesLength. */
#define TAMGA_HW_DESCRIPTOR_HEADER_BYTES 36u

/* The OS code behind the last io-error or permission-denied this thread produced,
 * so it rides along with the reason (contract 3.8). A number, never a path. */
static TAMGA_THREAD_LOCAL int tamga_hw_last_os_error;

static tamga_hw_reason tamga_hw_win_reason(DWORD err) {
    switch (err) {
    case ERROR_ACCESS_DENIED:
        tamga_hw_last_os_error = (int)err;
        return TAMGA_HW_REASON_PERMISSION_DENIED;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return TAMGA_HW_REASON_MISSING;
    default:
        tamga_hw_last_os_error = (int)err;
        return TAMGA_HW_REASON_IO_ERROR;
    }
}

/* An io-error with no OS code behind it. */
static tamga_hw_reason tamga_hw_win_io_error(void) {
    tamga_hw_last_os_error = 0;
    return TAMGA_HW_REASON_IO_ERROR;
}

/* --- SMBIOS ------------------------------------------------------------- */

static tamga_hw_reason tamga_hw_win_smbios(TamgaHwSmbiosResult *result) {
    UINT size;
    UINT got;
    unsigned char *blob;
    uint8_t major = 0;
    uint8_t minor = 0;
    const unsigned char *table = NULL;
    size_t table_len = 0u;

    /* SAFETY: a NULL buffer with size 0 is the documented way to ask for the
     * required size. */
    size = GetSystemFirmwareTable(TAMGA_HW_RSMB, 0, NULL, 0);
    if (size == 0u) {
        return tamga_hw_win_reason(GetLastError());
    }
    if (size > TAMGA_HW_MAX_SMBIOS) {
        return tamga_hw_win_io_error();
    }
    blob = (unsigned char *)tamga_malloc(size);
    if (blob == NULL) {
        return tamga_hw_win_io_error();
    }
    /* SAFETY: `blob` has `size` writable bytes and `size` is what is passed, so
     * the call cannot write past it. The return value is re-checked against
     * `size` because the table can change between the two calls. */
    got = GetSystemFirmwareTable(TAMGA_HW_RSMB, 0, blob, size);
    if (got == 0u || got > size) {
        tamga_hw_reason reason =
            (got == 0u) ? tamga_hw_win_reason(GetLastError()) : tamga_hw_win_io_error();
        tamga_secure_free(blob, size);
        return reason;
    }
    if (!tamga_hw_smbios_split_raw(blob, got, &major, &minor, &table, &table_len)) {
        tamga_secure_free(blob, size);
        return TAMGA_HW_REASON_MISSING;
    }
    tamga_hw_smbios_extract(major, minor, table, table_len, result);
    tamga_secure_free(blob, size);
    return TAMGA_HW_OK;
}

static tamga_hw_reason tamga_hw_win_smbios_source(tamga_hw_source source, TamgaHwValue *out) {
    TamgaHwSmbiosResult result;
    tamga_hw_reason reason;

    memset(&result, 0, sizeof(result));
    reason = tamga_hw_win_smbios(&result);
    if (reason == TAMGA_HW_OK) {
        if (source == TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID) {
            if (result.system_uuid.reason == TAMGA_HW_OK) {
                reason = tamga_hw_value_set(out, result.system_uuid.value.text,
                                            result.system_uuid.value.len)
                             ? TAMGA_HW_OK
                             : tamga_hw_win_io_error();
            } else {
                reason = result.system_uuid.reason;
            }
        } else {
            /* The system serial, then the baseboard serial; the shared fallback
             * rule (contract 3.3) is the one the detector vectors test. */
            reason = tamga_hw_serial_fallback(&result.system_serial, &result.board_serial, out);
        }
    }
    tamga_hw_smbios_result_wipe(&result);
    return reason;
}

/* --- boot-disk-serial --------------------------------------------------- */

static HANDLE tamga_hw_win_open_device(const wchar_t *path) {
    /* Access 0: the IOCTLs below need a handle, not read or write access. */
    return CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
}

/* The lowest physical disk number behind the system volume. */
static tamga_hw_reason tamga_hw_win_system_disk(DWORD *disk_number) {
    wchar_t system_dir[MAX_PATH];
    wchar_t volume[] = L"\\\\.\\X:";
    /* VOLUME_DISK_EXTENTS ends in a one-element array that is really
     * NumberOfDiskExtents long, so the buffer is sized for many. */
    DWORD64 storage[TAMGA_HW_EXTENTS_QWORDS];
    DWORD returned = 0;
    DWORD length;
    uint32_t lowest = 0u;
    tamga_hw_reason reason;
    HANDLE handle;

    length = GetSystemDirectoryW(system_dir, (UINT)(sizeof(system_dir) / sizeof(system_dir[0])));
    if (length < 2u || length >= MAX_PATH || system_dir[1] != L':') {
        return tamga_hw_win_io_error();
    }
    volume[4] = system_dir[0];

    handle = tamga_hw_win_open_device(volume);
    if (handle == INVALID_HANDLE_VALUE) {
        return tamga_hw_win_reason(GetLastError());
    }
    memset(storage, 0, sizeof(storage));
    /* SAFETY: the output buffer is `sizeof(storage)` bytes and that is the size
     * passed; `handle` is a live handle closed on every path below. */
    if (!DeviceIoControl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, storage,
                         (DWORD)sizeof(storage), &returned, NULL)) {
        /* ERROR_MORE_DATA (a volume spanning more disks than the buffer holds)
         * is an error rather than a guess at which disk is lowest. */
        reason = tamga_hw_win_reason(GetLastError());
        (void)CloseHandle(handle);
        return reason;
    }
    (void)CloseHandle(handle);

    /* The count and every extent are checked against `returned`. */
    reason = tamga_hw_disk_extents_lowest((const unsigned char *)storage,
                                          (returned > sizeof(storage)) ? 0u : returned, &lowest);
    if (reason == TAMGA_HW_OK) {
        *disk_number = lowest;
    }
    return reason;
}

/*
 * Queries the storage descriptor of physical disk `disk` into `storage`. Used by
 * the reader and by the structural probe below, so both look at the same bytes.
 */
static tamga_hw_reason tamga_hw_win_descriptor(DWORD disk, void *storage, DWORD capacity,
                                               DWORD *returned) {
    wchar_t device[48];
    STORAGE_PROPERTY_QUERY query;
    HANDLE handle;
    tamga_hw_reason reason = TAMGA_HW_OK;
    int written;

    written = swprintf(device, sizeof(device) / sizeof(device[0]), L"\\\\.\\PhysicalDrive%lu",
                       (unsigned long)disk);
    if (written < 0) {
        return tamga_hw_win_io_error();
    }
    handle = tamga_hw_win_open_device(device);
    if (handle == INVALID_HANDLE_VALUE) {
        return tamga_hw_win_reason(GetLastError());
    }

    memset(&query, 0, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    memset(storage, 0, capacity);
    /* SAFETY: the output buffer is `capacity` bytes and that is the size passed;
     * the input is a fully initialised query of its true size. */
    if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, (DWORD)sizeof(query),
                         storage, capacity, returned, NULL)) {
        reason = tamga_hw_win_reason(GetLastError());
        tamga_secure_zero(storage, capacity);
    }
    (void)CloseHandle(handle);
    return reason;
}

static tamga_hw_reason tamga_hw_win_boot_disk_serial(TamgaHwValue *out) {
    DWORD disk = 0;
    DWORD64 storage[TAMGA_HW_STORAGE_BUF / sizeof(DWORD64)];
    DWORD returned = 0;
    tamga_hw_reason reason;

    reason = tamga_hw_win_system_disk(&disk);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    reason = tamga_hw_win_descriptor(disk, storage, (DWORD)sizeof(storage), &returned);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }

    /* The parser checks every offset against `returned`, the bytes the driver
     * actually filled. */
    reason = tamga_hw_storage_descriptor_serial((const unsigned char *)storage,
                                                (returned > sizeof(storage)) ? 0u : returned, out);
    tamga_secure_zero(storage, sizeof(storage));
    return reason;
}

void tamga_hw_disk_probe_wipe(TamgaHwDiskProbe *probe) {
    if (probe->serial != NULL) {
        tamga_secure_free(probe->serial, probe->serial_len + 1u);
    }
    memset(probe, 0, sizeof(*probe));
}

/*
 * The structural facts behind boot-disk-serial, gathered through the same two
 * calls the reader makes. A runner VM may have a disk descriptor with NO serial
 * (SerialNumberOffset 0): the source is then rightly `missing`, and this is how a
 * test tells that apart from a reader that failed to read one that is there. Every
 * field is a number; the serial bytes, when there are any, are the raw string the
 * descriptor holds, for the caller to hash and wipe -- never to print.
 */
bool tamga_hw_disk_probe(TamgaHwDiskProbe *probe) {
    DWORD64 storage[TAMGA_HW_STORAGE_BUF / sizeof(DWORD64)];
    DWORD returned = 0;
    DWORD disk = 0;
    const STORAGE_DEVICE_DESCRIPTOR *descriptor = (const STORAGE_DEVICE_DESCRIPTOR *)storage;
    const unsigned char *bytes = (const unsigned char *)storage;

    memset(probe, 0, sizeof(*probe));
    tamga_hw_last_os_error = 0;
    probe->failed = tamga_hw_win_system_disk(&disk);
    if (probe->failed != TAMGA_HW_OK) {
        probe->os_error = tamga_hw_last_os_error;
        return false;
    }
    probe->volume_ok = true;
    probe->disk_number = (uint32_t)disk;
    probe->failed = tamga_hw_win_descriptor(disk, storage, (DWORD)sizeof(storage), &returned);
    if (probe->failed != TAMGA_HW_OK) {
        probe->os_error = tamga_hw_last_os_error;
        return false;
    }
    probe->descriptor_ok = true;
    probe->returned = (uint32_t)returned;
    if (returned >= TAMGA_HW_DESCRIPTOR_HEADER_BYTES && returned <= sizeof(storage)) {
        size_t end;

        probe->descriptor_size = (uint32_t)descriptor->Size;
        probe->serial_offset = (uint32_t)descriptor->SerialNumberOffset;
        probe->bus_type = (uint32_t)descriptor->BusType;
        if (probe->serial_offset >= TAMGA_HW_DESCRIPTOR_HEADER_BYTES &&
            probe->serial_offset < returned) {
            for (end = probe->serial_offset; end < returned && bytes[end] != 0u; end++) {
            }
            if (end < returned) {
                probe->serial_len = end - probe->serial_offset;
                probe->serial = (unsigned char *)tamga_malloc(probe->serial_len + 1u);
                if (probe->serial != NULL) {
                    memcpy(probe->serial, bytes + probe->serial_offset, probe->serial_len);
                    probe->serial[probe->serial_len] = 0u;
                }
            }
        }
    }
    tamga_secure_zero(storage, sizeof(storage));
    return true;
}

/* --- permanent-mac ------------------------------------------------------ */

static tamga_hw_reason tamga_hw_win_adapters(IP_ADAPTER_ADDRESSES **out_list, ULONG *out_size) {
    ULONG size = 15000u;
    int attempt;

    for (attempt = 0; attempt < 4; attempt++) {
        IP_ADAPTER_ADDRESSES *list = (IP_ADAPTER_ADDRESSES *)tamga_malloc(size);
        /* `size` is overwritten with the size the call WANTS, so what was
         * allocated is kept to wipe exactly that much. */
        const ULONG allocated = size;
        ULONG rc;

        if (list == NULL) {
            return tamga_hw_win_io_error();
        }
        /* SAFETY: `list` has `size` writable bytes and `size` is passed by
         * pointer, so the call reports a too-small buffer instead of writing
         * past it. */
        rc = GetAdaptersAddresses(
            AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            NULL, list, &size);
        if (rc == NO_ERROR) {
            *out_list = list;
            *out_size = allocated;
            return TAMGA_HW_OK;
        }
        /* Whatever the failed call wrote is wiped too: it can hold MACs. */
        tamga_secure_free(list, allocated);
        if (rc == ERROR_NO_DATA) {
            /* No adapter at all: nothing eligible, which is `missing`. */
            return TAMGA_HW_REASON_MISSING;
        }
        if (rc != ERROR_BUFFER_OVERFLOW || size > TAMGA_HW_MAX_ADAPTER_BYTES) {
            return tamga_hw_win_reason(rc);
        }
    }
    return tamga_hw_win_io_error();
}

static tamga_hw_reason tamga_hw_win_permanent_mac(TamgaHwValue *out) {
    IP_ADAPTER_ADDRESSES *list = NULL;
    ULONG list_size = 0;
    const IP_ADAPTER_ADDRESSES *cursor;
    TamgaHwAdapterPick pick;
    unsigned count = 0u;
    tamga_hw_reason reason;

    reason = tamga_hw_win_adapters(&list, &list_size);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    tamga_hw_adapter_pick_init(&pick);
    for (cursor = list; cursor != NULL && count < TAMGA_HW_MAX_ADAPTERS;
         cursor = cursor->Next, count++) {
        /* The selection rule (types, address, bytewise name order) lives in the
         * portable parser, where it is tested on every platform. */
        tamga_hw_adapter_consider(&pick, cursor->AdapterName, (uint32_t)cursor->IfType,
                                  cursor->PhysicalAddress, (size_t)cursor->PhysicalAddressLength);
    }
    reason = tamga_hw_adapter_pick_finish(&pick, out);
    /* The list holds every adapter's MAC and `pick` a copy of the chosen one. */
    tamga_hw_adapter_pick_wipe(&pick);
    tamga_secure_free(list, list_size);
    return reason;
}

/* --- os-machine-id ------------------------------------------------------ */

static tamga_hw_reason tamga_hw_win_machine_guid(TamgaHwValue *out) {
    wchar_t wide[128];
    DWORD size = (DWORD)sizeof(wide);
    DWORD type = 0;
    HKEY key = NULL;
    LONG rc;
    tamga_hw_reason reason;

    /* KEY_WOW64_64KEY so a 32-bit process reads the same value as a 64-bit one. */
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0,
                       KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (rc != ERROR_SUCCESS) {
        return tamga_hw_win_reason((DWORD)rc);
    }
    memset(wide, 0, sizeof(wide));
    /* SAFETY: `wide` is `size` bytes and `size` is passed by pointer, so a
     * longer value is reported as ERROR_MORE_DATA rather than overflowing. */
    rc = RegQueryValueExW(key, L"MachineGuid", NULL, &type, (LPBYTE)wide, &size);
    (void)RegCloseKey(key);
    if (rc != ERROR_SUCCESS) {
        reason = tamga_hw_win_reason((DWORD)rc);
    } else if (type != REG_SZ || size > sizeof(wide) || (size % sizeof(wchar_t)) != 0u) {
        reason = TAMGA_HW_REASON_MISSING;
    } else {
        /* wchar_t is 16 bits on Windows, so the units are the UTF-16 code units. */
        reason =
            tamga_hw_machine_guid_from_wide((const uint16_t *)wide, size / sizeof(wchar_t), out);
    }
    tamga_secure_zero(wide, sizeof(wide));
    return reason;
}

static tamga_hw_reason tamga_hw_windows_read_source(tamga_hw_source source, TamgaHwValue *out) {
    memset(out, 0, sizeof(*out));
    switch (source) {
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
        return tamga_hw_win_smbios_source(source, out);
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
        return tamga_hw_win_boot_disk_serial(out);
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
        return tamga_hw_win_permanent_mac(out);
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
        return tamga_hw_win_machine_guid(out);
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
    default:
        return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
    }
}

tamga_hw_reason tamga_hw_windows_read(tamga_hw_source source, TamgaHwValue *out) {
    tamga_hw_reason reason;

    tamga_hw_last_os_error = 0;
    reason = tamga_hw_windows_read_source(source, out);
    if (reason == TAMGA_HW_REASON_IO_ERROR || reason == TAMGA_HW_REASON_PERMISSION_DENIED) {
        out->os_error = tamga_hw_last_os_error;
    }
    return reason;
}

#endif /* _WIN32 */
