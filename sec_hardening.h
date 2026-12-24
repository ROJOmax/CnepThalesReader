/*
 * Runtime & static hardening primitives for PinVerifyService.
 * - Release debug-log stripping
 * - Stack-decoded obfuscated strings & APDU templates (wiped after use)
 * - Dynamic winscard.dll resolution (hides smartcard APIs from IAT)
 * - Multi-signal anti-debugging (PEB, remote debugger, NtQueryInformationProcess)
 * - Post-build stamped .text section CRC32 self-integrity verification
 */

#ifndef SEC_HARDENING_H
#define SEC_HARDENING_H

#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winscard.h>

#ifdef ENABLE_DEBUG_LOGS
#include <stdio.h>
#define DBG_LOG(...) do { fprintf(stderr, __VA_ARGS__); fflush(stderr); } while (0)
#else
#define DBG_LOG(...) ((void)0)
#endif

/* ---------------------- Obfuscated string & byte tables ---------------------- */

static const unsigned char OBF_REG_SUBKEY[]        = { 0x09, 0x30, 0xE2, 0x9D, 0xB9, 0x52, 0x6A, 0x18, 0xDE, 0xF7, 0xA5, 0x9F, 0x40, 0x5E, 0x12, 0xEC, 0xCC, 0xB6, 0xA7, 0x7C, 0x4C, 0x15, 0xE1, 0xCE, 0xB7, 0xF7 }; /* key=0x5A */
static const unsigned char OBF_REG_VAL_JSON[]      = { 0x76, 0x12, 0xE9, 0xC5, 0x80, 0x94, 0x6E, 0x57, 0x64 }; /* key=0x3C */
static const unsigned char OBF_DEFAULT_SUBDIR[]    = { 0x21, 0xFF, 0xD5, 0xB6, 0x60, 0x58, 0x26, 0x12, 0xE0, 0xED, 0x86, 0x7A, 0x5B, 0x3B, 0x14, 0xF9, 0xC1 }; /* key=0x71 */
static const unsigned char OBF_DEFAULT_JSON[]      = { 0x59, 0x27, 0x1D, 0xC7, 0xCE, 0x96, 0x66, 0x58, 0x24, 0x05, 0xB5, 0xAA, 0x96, 0x65, 0x41, 0x54 }; /* key=0x29 */
static const unsigned char OBF_READER_HINT[]       = { 0xDD, 0x97, 0xDF, 0x0D }; /* key=0x9E */
static const unsigned char OBF_ARG_JSON_PATH[]     = { 0x69, 0x44, 0xE4, 0xC0, 0xB7, 0x93, 0x0F, 0x37, 0x0D, 0xE5, 0xDE, 0xDB }; /* key=0x44 */
static const unsigned char OBF_ENV_PROGDATA[]      = { 0x33, 0xFA, 0xC2, 0xB5, 0x85, 0x7D, 0x2C, 0x22, 0xEA, 0xC4, 0xB4, 0xFA }; /* key=0x63 */
static const unsigned char OBF_FALLBACK_PROGDATA[] = { 0xC6, 0x90, 0x93, 0xA4, 0x6B, 0x51, 0x04, 0xFA, 0xCC, 0xBF, 0xB3, 0x7D, 0x35, 0x07, 0x8B }; /* key=0x85 */

static const unsigned char OBF_DLL_WINSCARD[]      = { 0xD0, 0xA5, 0x9F, 0x65, 0x58, 0x01, 0xF7, 0xCE, 0xE1, 0x90, 0x75, 0x52, 0x63 }; /* key=0xA7 */
static const unsigned char OBF_DLL_NTDLL[]         = { 0xDC, 0xA3, 0x98, 0x4D, 0x2A, 0x45, 0xF4, 0xD9, 0xB6, 0xFF }; /* key=0xB2 */
static const unsigned char OBF_DLL_KERNEL32[]      = { 0xAA, 0x83, 0x79, 0x5E, 0x30, 0x16, 0xAC, 0xF6, 0xC7, 0x6A, 0x5F, 0x34, 0x7D }; /* key=0xC1 */

static const unsigned char OBF_FN_SCARD_EST[]      = { 0x4E, 0x01, 0x06, 0xFE, 0xD5, 0x93, 0x88, 0x54, 0x24, 0x08, 0xE3, 0xDD, 0xAA, 0x96, 0x60, 0x27, 0x03, 0xE6, 0xD2, 0xA4, 0x75, 0x26 }; /* key=0x1D */
static const unsigned char OBF_FN_SCARD_REL[]      = { 0x7D, 0x10, 0x19, 0xEF, 0xA6, 0xB5, 0x69, 0x5D, 0x33, 0x1A, 0xD3, 0xA0, 0xA9, 0x60, 0x5A, 0x2D, 0x1B, 0xDB, 0xBC, 0xED }; /* key=0x2E */
static const unsigned char OBF_FN_SCARD_LIST[]     = { 0x6C, 0x27, 0xE8, 0xDC, 0xB7, 0xB4, 0x74, 0x31, 0x13, 0xDE, 0xD4, 0xB7, 0x9F, 0x45, 0x37, 0x19, 0xCE, 0xB4 }; /* key=0x3F */
static const unsigned char OBF_FN_SCARD_STAT[]     = { 0x19, 0x2C, 0xF5, 0xCB, 0xBA, 0x44, 0x4D, 0x39, 0x21, 0xE3, 0xDD, 0x95, 0x73, 0x58, 0x13, 0x1D, 0xFB, 0xD1, 0x83, 0x6C, 0x6F, 0x53 }; /* key=0x4A */
static const unsigned char OBF_FN_SCARD_CONN[]     = { 0x08, 0xC3, 0xC4, 0xB8, 0x8B, 0x57, 0x56, 0x30, 0xED, 0xCD, 0xAE, 0x86, 0x56, 0x3C }; /* key=0x5B */
static const unsigned char OBF_FN_SCARD_DISC[]     = { 0x3F, 0xD2, 0xD7, 0xA9, 0x64, 0x61, 0x23, 0x1C, 0xF7, 0xD6, 0xB0, 0x6D, 0x4D, 0x2E, 0x06, 0x97 }; /* key=0x6C */
static const unsigned char OBF_FN_SCARD_RECON[]    = { 0x2E, 0xE1, 0xA6, 0x9E, 0x75, 0x64, 0x3E, 0xE3, 0xCA, 0xA4, 0x81, 0x71, 0x5A, 0x2A, 0x83 }; /* key=0x7D */
static const unsigned char OBF_FN_SCARD_BTX[]      = { 0xDD, 0xF0, 0xB9, 0x8F, 0x46, 0x05, 0x09, 0xF6, 0xDF, 0xB5, 0x54, 0x57, 0x2B, 0x01, 0xE7, 0xD8, 0xBD, 0x77, 0x41, 0x22, 0x1C, 0x97 }; /* key=0x8E */
static const unsigned char OBF_FN_SCARD_ETX[]      = { 0xCC, 0x87, 0x88, 0x7C, 0x57, 0x1D, 0x13, 0xC6, 0x93, 0x9E, 0x70, 0x58, 0x28, 0xE1, 0xC6, 0xBE, 0x86, 0x7B, 0x57, 0x5E }; /* key=0x9F */
static const unsigned char OBF_FN_SCARD_TX[]       = { 0xF2, 0x85, 0x8A, 0x62, 0x51, 0x0E, 0x0D, 0xC5, 0xA7, 0x9D, 0x7E, 0x51, 0x29, 0x82 }; /* key=0xA1 */
static const unsigned char OBF_FN_SCARD_CTL[]      = { 0xE0, 0x9B, 0x9C, 0x50, 0x23, 0x2F, 0xFE, 0xD8, 0xAF, 0x72, 0x4A, 0x26, 0x6F }; /* key=0xB3 */
static const unsigned char OBF_FN_NTQIP[]          = { 0x9A, 0x8D, 0x4F, 0x36, 0x0D, 0xFF, 0xCB, 0x9E, 0x92, 0x47, 0x29, 0x19, 0xFD, 0xD4, 0xAE, 0x96, 0x4B, 0x27, 0x3E, 0xE1, 0xD7, 0xBE, 0x67, 0x54, 0x3F, 0x71 }; /* key=0xD4 */
static const unsigned char OBF_FN_CRDP[]           = { 0xA6, 0x62, 0x4A, 0x37, 0x12, 0xCC, 0xA6, 0x85, 0x62, 0x46, 0x32, 0x38, 0xC4, 0xA4, 0x9E, 0x77, 0x52, 0x3F, 0x0D, 0xF4, 0xBB, 0x8B, 0x60, 0x5D, 0x33, 0xF6, 0xA7 }; /* key=0xE5 */

static const unsigned char OBF_LIVRET_AID[]        = { 0xEF, 0x74, 0x99, 0xBB, 0xC3 }; /* key=0x4F */
static const unsigned char OBF_APDU_GET_TRIES[]    = { 0xE7, 0x46, 0x2E, 0xC1, 0xFB }; /* key=0x67 */
static const unsigned char OBF_APDU_VERIFY_PIN[]   = { 0x93, 0x98, 0xDD, 0x82, 0x2F, 0x6C, 0x8E, 0x69, 0x44, 0x1F, 0xFA, 0xD5, 0xB0 }; /* key=0x93 */

static inline void sec_decode_bytes(const unsigned char *enc, size_t len,
                                    unsigned char key, unsigned char *out) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (unsigned char)(enc[i] ^ ((key + (unsigned int)i * 37u) & 0xFFu));
    }
}

static inline void sec_decode_str(const unsigned char *enc, size_t len,
                                  unsigned char key, char *out, size_t out_cap) {
    size_t n = (len < out_cap) ? len : (out_cap - 1);
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(enc[i] ^ ((key + (unsigned int)i * 37u) & 0xFFu));
    }
    out[out_cap - 1] = 0;
}

static inline void sec_wipe(void *ptr, size_t len) {
    SecureZeroMemory(ptr, len);
}

/* ---------------------- Dynamic winscard.dll resolution ---------------------- */

typedef LONG (WINAPI *pfn_SCardEstablishContext)(DWORD, LPCVOID, LPCVOID, LPSCARDCONTEXT);
typedef LONG (WINAPI *pfn_SCardReleaseContext)(SCARDCONTEXT);
typedef LONG (WINAPI *pfn_SCardListReadersA)(SCARDCONTEXT, LPCSTR, LPSTR, LPDWORD);
typedef LONG (WINAPI *pfn_SCardGetStatusChangeA)(SCARDCONTEXT, DWORD, LPSCARD_READERSTATEA, DWORD);
typedef LONG (WINAPI *pfn_SCardConnectA)(SCARDCONTEXT, LPCSTR, DWORD, DWORD, LPSCARDHANDLE, LPDWORD);
typedef LONG (WINAPI *pfn_SCardDisconnect)(SCARDHANDLE, DWORD);
typedef LONG (WINAPI *pfn_SCardReconnect)(SCARDHANDLE, DWORD, DWORD, DWORD, LPDWORD);
typedef LONG (WINAPI *pfn_SCardBeginTransaction)(SCARDHANDLE);
typedef LONG (WINAPI *pfn_SCardEndTransaction)(SCARDHANDLE, DWORD);
typedef LONG (WINAPI *pfn_SCardTransmit)(SCARDHANDLE, LPCSCARD_IO_REQUEST, LPCBYTE, DWORD, LPSCARD_IO_REQUEST, LPBYTE, LPDWORD);
typedef LONG (WINAPI *pfn_SCardControl)(SCARDHANDLE, DWORD, LPCVOID, DWORD, LPVOID, DWORD, LPDWORD);

typedef struct {
    HMODULE                   hMod;
    pfn_SCardEstablishContext EstablishContext;
    pfn_SCardReleaseContext   ReleaseContext;
    pfn_SCardListReadersA     ListReadersA;
    pfn_SCardGetStatusChangeA GetStatusChangeA;
    pfn_SCardConnectA         ConnectA;
    pfn_SCardDisconnect       Disconnect;
    pfn_SCardReconnect        Reconnect;
    pfn_SCardBeginTransaction BeginTransaction;
    pfn_SCardEndTransaction   EndTransaction;
    pfn_SCardTransmit         Transmit;
    pfn_SCardControl          Control;
} sec_scard_api_t;

static sec_scard_api_t g_scard;
static const SCARD_IO_REQUEST g_pci_t0 = { SCARD_PROTOCOL_T0, sizeof(SCARD_IO_REQUEST) };
static const SCARD_IO_REQUEST g_pci_t1 = { SCARD_PROTOCOL_T1, sizeof(SCARD_IO_REQUEST) };

static FARPROC sec_resolve_obf(HMODULE hMod, const unsigned char *enc, size_t len, unsigned char key) {
    char name[64];
    sec_decode_str(enc, len, key, name, sizeof(name));
    FARPROC fn = GetProcAddress(hMod, name);
    sec_wipe(name, sizeof(name));
    return fn;
}

static int sec_init_scard_api(void) {
    char dll_name[32];
    sec_decode_str(OBF_DLL_WINSCARD, sizeof(OBF_DLL_WINSCARD), 0xA7, dll_name, sizeof(dll_name));
    HMODULE h = LoadLibraryA(dll_name);
    sec_wipe(dll_name, sizeof(dll_name));
    if (!h) return 0;

    g_scard.hMod             = h;
    g_scard.EstablishContext = (pfn_SCardEstablishContext)sec_resolve_obf(h, OBF_FN_SCARD_EST,   sizeof(OBF_FN_SCARD_EST),   0x1D);
    g_scard.ReleaseContext   = (pfn_SCardReleaseContext)  sec_resolve_obf(h, OBF_FN_SCARD_REL,   sizeof(OBF_FN_SCARD_REL),   0x2E);
    g_scard.ListReadersA     = (pfn_SCardListReadersA)    sec_resolve_obf(h, OBF_FN_SCARD_LIST,  sizeof(OBF_FN_SCARD_LIST),  0x3F);
    g_scard.GetStatusChangeA = (pfn_SCardGetStatusChangeA)sec_resolve_obf(h, OBF_FN_SCARD_STAT,  sizeof(OBF_FN_SCARD_STAT),  0x4A);
    g_scard.ConnectA         = (pfn_SCardConnectA)        sec_resolve_obf(h, OBF_FN_SCARD_CONN,  sizeof(OBF_FN_SCARD_CONN),  0x5B);
    g_scard.Disconnect       = (pfn_SCardDisconnect)      sec_resolve_obf(h, OBF_FN_SCARD_DISC,  sizeof(OBF_FN_SCARD_DISC),  0x6C);
    g_scard.Reconnect        = (pfn_SCardReconnect)       sec_resolve_obf(h, OBF_FN_SCARD_RECON, sizeof(OBF_FN_SCARD_RECON), 0x7D);
    g_scard.BeginTransaction = (pfn_SCardBeginTransaction)sec_resolve_obf(h, OBF_FN_SCARD_BTX,   sizeof(OBF_FN_SCARD_BTX),   0x8E);
    g_scard.EndTransaction   = (pfn_SCardEndTransaction)  sec_resolve_obf(h, OBF_FN_SCARD_ETX,   sizeof(OBF_FN_SCARD_ETX),   0x9F);
    g_scard.Transmit         = (pfn_SCardTransmit)        sec_resolve_obf(h, OBF_FN_SCARD_TX,    sizeof(OBF_FN_SCARD_TX),    0xA1);
    g_scard.Control          = (pfn_SCardControl)         sec_resolve_obf(h, OBF_FN_SCARD_CTL,   sizeof(OBF_FN_SCARD_CTL),   0xB3);

    return (g_scard.EstablishContext && g_scard.ReleaseContext && g_scard.ListReadersA &&
            g_scard.GetStatusChangeA && g_scard.ConnectA && g_scard.Disconnect &&
            g_scard.Reconnect && g_scard.BeginTransaction && g_scard.EndTransaction &&
            g_scard.Transmit && g_scard.Control);
}

/* ---------------------- Multi-signal anti-debugging ---------------------- */

typedef LONG (WINAPI *pfn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *pfn_CheckRemoteDebuggerPresent)(HANDLE, PBOOL);

static int sec_is_debugged(void) {
    if (IsDebuggerPresent()) return 1;

    char mod_name[32];
    sec_decode_str(OBF_DLL_KERNEL32, sizeof(OBF_DLL_KERNEL32), 0xC1, mod_name, sizeof(mod_name));
    HMODULE hK32 = GetModuleHandleA(mod_name);
    sec_wipe(mod_name, sizeof(mod_name));
    if (hK32) {
        pfn_CheckRemoteDebuggerPresent fnCrdp =
            (pfn_CheckRemoteDebuggerPresent)sec_resolve_obf(hK32, OBF_FN_CRDP, sizeof(OBF_FN_CRDP), 0xE5);
        if (fnCrdp) {
            BOOL remote = FALSE;
            if (fnCrdp(GetCurrentProcess(), &remote) && remote) return 1;
        }
    }

    sec_decode_str(OBF_DLL_NTDLL, sizeof(OBF_DLL_NTDLL), 0xB2, mod_name, sizeof(mod_name));
    HMODULE hNt = GetModuleHandleA(mod_name);
    sec_wipe(mod_name, sizeof(mod_name));
    if (hNt) {
        pfn_NtQueryInformationProcess fnNtQip =
            (pfn_NtQueryInformationProcess)sec_resolve_obf(hNt, OBF_FN_NTQIP, sizeof(OBF_FN_NTQIP), 0xD4);
        if (fnNtQip) {
            ULONG_PTR debug_port = 0;
            if (fnNtQip(GetCurrentProcess(), 7 /* ProcessDebugPort */,
                        &debug_port, sizeof(debug_port), NULL) == 0 && debug_port != 0) {
                return 1;
            }
            HANDLE debug_obj = NULL;
            if (fnNtQip(GetCurrentProcess(), 30 /* ProcessDebugObjectHandle */,
                        &debug_obj, sizeof(debug_obj), NULL) == 0 && debug_obj != NULL) {
                return 1;
            }
        }
    }
    return 0;
}

/* ---------------------- .text section CRC32 self-integrity ---------------------- */

typedef struct {
    uint32_t magic1;
    uint32_t magic2;
    uint32_t text_rva;
    uint32_t text_size;
    uint32_t expected_crc;
    uint32_t enabled;
} sec_integrity_stamp_t;

/* Stamped post-build by tools/stamp_integrity.py; magic fields are scrambled after stamping. */
static volatile sec_integrity_stamp_t g_sec_stamp = {
    0x50565349u, 0x48415348u, 0u, 0u, 0u, 0u
};

static uint32_t sec_crc32(const unsigned char *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static int sec_verify_integrity(void) {
    uint32_t enabled = g_sec_stamp.enabled;
    if (!enabled) {
#ifdef SEC_REQUIRE_STAMP
        return 0;
#else
        return 1;
#endif
    }
    uint32_t rva  = g_sec_stamp.text_rva;
    uint32_t size = g_sec_stamp.text_size;
    uint32_t want = g_sec_stamp.expected_crc;
    if (rva == 0 || size == 0) return 0;

    const unsigned char *base = (const unsigned char *)GetModuleHandleA(NULL);
    if (!base) return 0;

    uint32_t actual = sec_crc32(base + rva, (size_t)size);
    return (actual == want);
}

/* Subtle exit on tamper/debug detection (no diagnostic output). */
static inline void sec_guard_check(void) {
    if (sec_is_debugged() || !sec_verify_integrity()) {
        ExitProcess(0);
    }
}

#endif /* SEC_HARDENING_H */
