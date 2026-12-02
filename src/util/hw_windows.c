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

/* clang-format off */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winioctl.h>
/* clang-format on */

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
/* STORAGE_DEVICE_DESCRIPTOR up to and including RawPropertiesLength: contract 3.3. */
#define TAMGA_HW_DESCRIPTOR_HEADER 36u
#define TAMGA_HW_MAC_LEN 6u

static tamga_hw_reason tamga_hw_win_reason(DWORD err) {
    switch (err) {
    case ERROR_ACCESS_DENIED:
        return TAMGA_HW_REASON_PERMISSION_DENIED;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return TAMGA_HW_REASON_MISSING;
    default:
        return TAMGA_HW_REASON_IO_ERROR;
    }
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
        return TAMGA_HW_REASON_IO_ERROR;
    }
    blob = (unsigned char *)tamga_malloc(size);
    if (blob == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    /* SAFETY: `blob` has `size` writable bytes and `size` is what is passed, so
     * the call cannot write past it. The return value is re-checked against
     * `size` because the table can change between the two calls. */
    got = GetSystemFirmwareTable(TAMGA_HW_RSMB, 0, blob, size);
    if (got == 0u || got > size) {
        tamga_hw_reason reason =
            (got == 0u) ? tamga_hw_win_reason(GetLastError()) : TAMGA_HW_REASON_IO_ERROR;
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

static tamga_hw_reason tamga_hw_win_copy_field(const TamgaHwSmbiosField *field, TamgaHwValue *out) {
    if (field->reason != TAMGA_HW_OK) {
        return field->reason;
    }
    memcpy(out, &field->value, sizeof(*out));
    return TAMGA_HW_OK;
}

static tamga_hw_reason tamga_hw_win_smbios_source(tamga_hw_source source, TamgaHwValue *out) {
    TamgaHwSmbiosResult result;
    tamga_hw_reason reason;

    memset(&result, 0, sizeof(result));
    reason = tamga_hw_win_smbios(&result);
    if (reason == TAMGA_HW_OK) {
        if (source == TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID) {
            reason = tamga_hw_win_copy_field(&result.system_uuid, out);
        } else {
            /* System serial, then baseboard serial (contract 3.3). Both always
             * exist on Windows, so when neither is usable the reason is the
             * system serial's. */
            reason = tamga_hw_win_copy_field(&result.system_serial, out);
            if (reason != TAMGA_HW_OK) {
                tamga_hw_reason board = tamga_hw_win_copy_field(&result.board_serial, out);

                if (board == TAMGA_HW_OK) {
                    reason = TAMGA_HW_OK;
                }
            }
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
    VOLUME_DISK_EXTENTS *extents = (VOLUME_DISK_EXTENTS *)storage;
    DWORD returned = 0;
    DWORD length;
    DWORD i;
    DWORD lowest;
    HANDLE handle;

    length = GetSystemDirectoryW(system_dir, (UINT)(sizeof(system_dir) / sizeof(system_dir[0])));
    if (length < 2u || length >= MAX_PATH || system_dir[1] != L':') {
        return TAMGA_HW_REASON_IO_ERROR;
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
        tamga_hw_reason reason = tamga_hw_win_reason(GetLastError());
        (void)CloseHandle(handle);
        return reason;
    }
    (void)CloseHandle(handle);

    if (returned < offsetof(VOLUME_DISK_EXTENTS, Extents) || extents->NumberOfDiskExtents == 0u ||
        extents->NumberOfDiskExtents > TAMGA_HW_MAX_EXTENTS ||
        returned < offsetof(VOLUME_DISK_EXTENTS, Extents) +
                       (size_t)extents->NumberOfDiskExtents * sizeof(DISK_EXTENT)) {
        return TAMGA_HW_REASON_MISSING;
    }
    lowest = extents->Extents[0].DiskNumber;
    for (i = 1u; i < extents->NumberOfDiskExtents; i++) {
        if (extents->Extents[i].DiskNumber < lowest) {
            lowest = extents->Extents[i].DiskNumber;
        }
    }
    *disk_number = lowest;
    return TAMGA_HW_OK;
}

static tamga_hw_reason tamga_hw_win_boot_disk_serial(TamgaHwValue *out) {
    DWORD disk = 0;
    wchar_t device[48];
    STORAGE_PROPERTY_QUERY query;
    DWORD64 storage[TAMGA_HW_STORAGE_BUF / sizeof(DWORD64)];
    unsigned char *bytes = (unsigned char *)storage;
    const STORAGE_DEVICE_DESCRIPTOR *descriptor = (const STORAGE_DEVICE_DESCRIPTOR *)storage;
    DWORD returned = 0;
    DWORD offset;
    HANDLE handle;
    tamga_hw_reason reason;
    size_t room;
    size_t serial_len;
    int written;

    reason = tamga_hw_win_system_disk(&disk);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    written = swprintf(device, sizeof(device) / sizeof(device[0]), L"\\\\.\\PhysicalDrive%lu",
                       (unsigned long)disk);
    if (written < 0) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    handle = tamga_hw_win_open_device(device);
    if (handle == INVALID_HANDLE_VALUE) {
        return tamga_hw_win_reason(GetLastError());
    }

    memset(&query, 0, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    memset(storage, 0, sizeof(storage));
    /* SAFETY: the output buffer is `sizeof(storage)` bytes and that is the size
     * passed; the input is a fully initialised query of its true size. */
    if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, (DWORD)sizeof(query),
                         storage, (DWORD)sizeof(storage), &returned, NULL)) {
        reason = tamga_hw_win_reason(GetLastError());
        (void)CloseHandle(handle);
        return reason;
    }
    (void)CloseHandle(handle);

    if (returned < TAMGA_HW_DESCRIPTOR_HEADER || returned > sizeof(storage)) {
        tamga_secure_zero(storage, sizeof(storage));
        return TAMGA_HW_REASON_MISSING;
    }
    offset = descriptor->SerialNumberOffset;
    /* 0 means "no serial", and an offset inside the header is not a string.
     * Anything at or past the bytes returned is a driver handing back an offset
     * it did not fill (some use 0xFFFFFFFF). */
    if (offset < TAMGA_HW_DESCRIPTOR_HEADER || (size_t)offset >= returned) {
        tamga_secure_zero(storage, sizeof(storage));
        return TAMGA_HW_REASON_MISSING;
    }
    room = (size_t)returned - (size_t)offset;
    serial_len = 0u;
    while (serial_len < room && bytes[offset + serial_len] != 0u) {
        serial_len++;
    }
    if (serial_len == room) {
        /* No terminator inside what was returned. */
        tamga_secure_zero(storage, sizeof(storage));
        return TAMGA_HW_REASON_MISSING;
    }
    /* The string is used exactly as returned: a driver that byte-swaps ATA
     * serials is not corrected for, so every SDK agrees with the vectors rather
     * than with the drive's label. */
    reason = tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, bytes + offset, serial_len, out);
    tamga_secure_zero(storage, sizeof(storage));
    return reason;
}

/* --- permanent-mac ------------------------------------------------------ */

static bool tamga_hw_win_mac_is_filler(const unsigned char *mac) {
    unsigned char all_zero = 0u;
    unsigned char all_ff = 0xFFu;
    size_t i;

    for (i = 0u; i < TAMGA_HW_MAC_LEN; i++) {
        all_zero = (unsigned char)(all_zero | mac[i]);
        all_ff = (unsigned char)(all_ff & mac[i]);
    }
    return all_zero == 0u || all_ff == 0xFFu;
}

static tamga_hw_reason tamga_hw_win_adapters(IP_ADAPTER_ADDRESSES **out_list, ULONG *out_size) {
    ULONG size = 15000u;
    int attempt;

    for (attempt = 0; attempt < 4; attempt++) {
        IP_ADAPTER_ADDRESSES *list = (IP_ADAPTER_ADDRESSES *)tamga_malloc(size);
        ULONG rc;

        if (list == NULL) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        /* SAFETY: `list` has `size` writable bytes and `size` is passed by
         * pointer, so the call reports a too-small buffer instead of writing
         * past it. */
        rc = GetAdaptersAddresses(
            AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            NULL, list, &size);
        if (rc == NO_ERROR) {
            *out_list = list;
            *out_size = size;
            return TAMGA_HW_OK;
        }
        tamga_free(list);
        if (rc != ERROR_BUFFER_OVERFLOW || size > TAMGA_HW_MAX_ADAPTER_BYTES) {
            return tamga_hw_win_reason(rc);
        }
    }
    return TAMGA_HW_REASON_IO_ERROR;
}

static tamga_hw_reason tamga_hw_win_permanent_mac(TamgaHwValue *out) {
    IP_ADAPTER_ADDRESSES *list = NULL;
    ULONG list_size = 0;
    const IP_ADAPTER_ADDRESSES *cursor;
    const IP_ADAPTER_ADDRESSES *best = NULL;
    unsigned char mac[TAMGA_HW_MAC_LEN];
    unsigned count = 0u;
    tamga_hw_reason reason;

    reason = tamga_hw_win_adapters(&list, &list_size);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    for (cursor = list; cursor != NULL && count < TAMGA_HW_MAX_ADAPTERS;
         cursor = cursor->Next, count++) {
        /* Ethernet and 802.11 only; loopback and tunnel types never match. */
        if ((cursor->IfType != IF_TYPE_ETHERNET_CSMACD && cursor->IfType != IF_TYPE_IEEE80211) ||
            cursor->PhysicalAddressLength != TAMGA_HW_MAC_LEN || cursor->AdapterName == NULL ||
            tamga_hw_win_mac_is_filler(cursor->PhysicalAddress)) {
            continue;
        }
        /* The adapter GUID, not IfIndex: the index is not stable across boots.
         * strcmp compares as unsigned char. */
        if (best == NULL || strcmp(cursor->AdapterName, best->AdapterName) < 0) {
            best = cursor;
        }
    }
    if (best == NULL) {
        tamga_secure_free(list, list_size);
        return TAMGA_HW_REASON_MISSING;
    }
    memcpy(mac, best->PhysicalAddress, sizeof(mac));
    tamga_secure_free(list, list_size);
    reason = tamga_hw_normalise(TAMGA_HW_KIND_MAC_BYTES, mac, sizeof(mac), out);
    tamga_secure_zero(mac, sizeof(mac));
    return reason;
}

/* --- os-machine-id ------------------------------------------------------ */

static tamga_hw_reason tamga_hw_win_machine_guid(TamgaHwValue *out) {
    wchar_t wide[128];
    char narrow[128];
    DWORD size = (DWORD)sizeof(wide);
    DWORD type = 0;
    HKEY key = NULL;
    LONG rc;
    size_t chars;
    size_t i;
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
        tamga_secure_zero(wide, sizeof(wide));
        return tamga_hw_win_reason((DWORD)rc);
    }
    if (type != REG_SZ || size > sizeof(wide) || (size % sizeof(wchar_t)) != 0u) {
        tamga_secure_zero(wide, sizeof(wide));
        return TAMGA_HW_REASON_MISSING;
    }
    chars = size / sizeof(wchar_t);
    while (chars > 0u && wide[chars - 1u] == L'\0') {
        chars--;
    }
    /* A GUID is ASCII; anything else is not a machine id. */
    for (i = 0u; i < chars; i++) {
        if (wide[i] == 0 || wide[i] > 0x7F) {
            tamga_secure_zero(wide, sizeof(wide));
            return TAMGA_HW_REASON_MISSING;
        }
        narrow[i] = (char)wide[i];
    }
    tamga_secure_zero(wide, sizeof(wide));
    reason =
        tamga_hw_normalise(TAMGA_HW_KIND_MACHINE_ID, (const unsigned char *)narrow, chars, out);
    tamga_secure_zero(narrow, sizeof(narrow));
    return reason;
}

tamga_hw_reason tamga_hw_windows_read(tamga_hw_source source, TamgaHwValue *out) {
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

#endif /* _WIN32 */
