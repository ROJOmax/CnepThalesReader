/*
 * Unattended EMV PIN verification service for LIVRET EPARGNE (AID A000000520).
 *
 * Runs with no console and no user interaction. It watches the reader,
 * and on every event (card read, PIN result, card removed) it rewrites
 * ONE status file in place — it does not create a new file per event.
 *
 * Build (MSVC x64 Native Tools prompt):
 *   cl /O2 /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup pin_verify_prod.c winscard.lib
 * Build (MinGW):
 *   gcc -O2 -mwindows -o pin_verify_prod.exe pin_verify_prod.c -lwinscard
 *
 * The /SUBSYSTEM:WINDOWS / -mwindows flags stop a console window from
 * flashing open; drop them if you want to see stderr while testing.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>
#include <winscard.h>

#pragma comment(lib, "winscard.lib")

/* ---------------------- Configuration: edit these ---------------------- */

#define OUTPUT_DIR_PATH      "C:\\Users\\yassi\\Desktop\\aniskabab"
#define OUTPUT_JSON_PATH     "C:\\Users\\yassi\\Desktop\\aniskabab\\pin_status.json"
// #define OUTPUT_DIR_PATH  "D:\\CLIENT"
// #define OUTPUT_JSON_PATH "D:\\CLIENT\\pin_status.json"
#define READER_NAME_HINT     "CT7"            /* substring to pick the reader */
#define LIVRET_AID_HEX       "A000000520"     /* the only application read */
#define PIN_MIN_DIGITS       4
#define PIN_MAX_DIGITS       4                /* LIVRET EPARGNE PIN is 4 digits */
#define RECONNECT_DELAY_MS   2000             /* retry delay when reader is gone */
#define CARD_WAIT_TIMEOUT_MS 30000            /* timeout waiting for a card (ms) */

/* ------------------------------------------------------------------------ */

#define CM_IOCTL_GET_FEATURE_REQUEST SCARD_CTL_CODE(3400)
#define FEATURE_VERIFY_PIN_DIRECT 0x06

#define MAX_RECORDS 16
#define MAX_RECORD_LEN 260
#define TLV_HEX_CAP 4096
#define READER_NAME_CAP 128

typedef struct { unsigned char data[MAX_RECORD_LEN]; size_t len; } record_t;

/* ============================== TLV reading ============================== */

/* Finds the first `tag`, searching inside constructed tags too. */
static const unsigned char *find_tag(const unsigned char *data, size_t len,
                                      unsigned int tag, size_t *vlen) {
    size_t i = 0;
    while (i < len) {
        if (data[i] == 0x00 || data[i] == 0xFF) { i++; continue; }
        unsigned char first = data[i];
        unsigned int t = first;
        i++;
        if ((first & 0x1F) == 0x1F) {
            if (i >= len) break;
            t = (t << 8) | data[i];
            i++;
        }
        if (i >= len) break;
        unsigned int L = data[i++];
        if (L & 0x80) {
            unsigned int n = L & 0x7F;
            if (i + n > len) break;
            L = 0;
            for (unsigned int k = 0; k < n; k++) L = (L << 8) | data[i + k];
            i += n;
        }
        if (i + L > len) break;
        if (t == tag) { *vlen = L; return data + i; }
        if (first & 0x20) {
            const unsigned char *found = find_tag(data + i, L, tag, vlen);
            if (found) return found;
        }
        i += L;
    }
    return NULL;
}

static const unsigned char *find_tag_any(record_t *recs, int n_recs,
                                          unsigned int tag, size_t *vlen) {
    for (int i = 0; i < n_recs; i++) {
        const unsigned char *v = find_tag(recs[i].data, recs[i].len, tag, vlen);
        if (v) return v;
    }
    return NULL;
}

static void hex_append(const unsigned char *data, size_t len, char *out, size_t out_cap) {
    size_t cur = strlen(out);
    for (size_t i = 0; i < len && cur + 2 < out_cap; i++) {
        sprintf(out + cur, "%02X", data[i]);
        cur += 2;
    }
    out[cur] = 0;
}

/* Extracts leaf/primitive TLV items from all read records into `out` as hex.
 * If a record is wrapped in template 0x70, its inner TLVs are extracted. */
static void extract_tlvs_from_buffer(const unsigned char *data, size_t len,
                                     char *out, size_t out_cap) {
    size_t i = 0;
    while (i < len) {
        if (data[i] == 0x00 || data[i] == 0xFF) { i++; continue; }
        size_t tlv_start = i;
        unsigned char first = data[i++];
        if ((first & 0x1F) == 0x1F) {
            if (i >= len) break;
            i++;
        }
        if (i >= len) break;
        unsigned int L = data[i++];
        if (L & 0x80) {
            unsigned int n = L & 0x7F;
            if (n == 0 || n > 4 || i + n > len) break;
            L = 0;
            for (unsigned int k = 0; k < n; k++) L = (L << 8) | data[i + k];
            i += n;
        }
        if (i + L > len) break;

        size_t value_offset = i;
        size_t tlv_end = i + L;

        if (first == 0x70) {
            extract_tlvs_from_buffer(data + value_offset, L, out, out_cap);
        } else {
            hex_append(data + tlv_start, tlv_end - tlv_start, out, out_cap);
        }
        i = tlv_end;
    }
}

static void collect_tlv_hex(record_t *recs, int n_recs, char *out, size_t out_cap) {
    out[0] = 0;
    for (int r = 0; r < n_recs; r++) {
        extract_tlvs_from_buffer(recs[r].data, recs[r].len, out, out_cap);
    }
}

static void hex_string(const unsigned char *data, size_t len, char *out) {
    for (size_t i = 0; i < len; i++) sprintf(out + i * 2, "%02X", data[i]);
    out[len * 2] = 0;
}

static int hex_to_bytes(const char *hex, unsigned char *out) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        sscanf(hex + i * 2, "%2x", &b);
        out[i] = (unsigned char)b;
    }
    return (int)n;
}

/* ============================== APDU transmit ============================== */

static LONG transmit(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pci,
                      const unsigned char *apdu, size_t apdu_len,
                      unsigned char *out, size_t *out_len,
                      unsigned char *sw1, unsigned char *sw2) {
    unsigned char cmd[261];
    if (apdu_len > sizeof(cmd)) return -1;
    memcpy(cmd, apdu, apdu_len);

    unsigned char buf[2048];
    DWORD buflen = sizeof(buf);
    LONG rc = SCardTransmit(hCard, pci, cmd, (DWORD)apdu_len, NULL, buf, &buflen);
    if (rc != SCARD_S_SUCCESS) return rc;

    if (buflen == 2 && buf[0] == 0x6C) {
        cmd[apdu_len - 1] = buf[1];
        buflen = sizeof(buf);
        rc = SCardTransmit(hCard, pci, cmd, (DWORD)apdu_len, NULL, buf, &buflen);
        if (rc != SCARD_S_SUCCESS) return rc;
    }

    unsigned char total_buf[2048];
    size_t total = buflen;
    memcpy(total_buf, buf, buflen);

    while (total >= 2 && total_buf[total - 2] == 0x61) {
        unsigned char le = total_buf[total - 1];
        total -= 2;
        unsigned char gr[5] = { 0x00, 0xC0, 0x00, 0x00, le };
        DWORD more_len = sizeof(buf);
        rc = SCardTransmit(hCard, pci, gr, 5, NULL, buf, &more_len);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (total + more_len > sizeof(total_buf)) return -1;
        memcpy(total_buf + total, buf, more_len);
        total += more_len;
    }

    if (total < 2) return -1;
    *sw1 = total_buf[total - 2];
    *sw2 = total_buf[total - 1];
    *out_len = total - 2;
    memcpy(out, total_buf, *out_len);
    return SCARD_S_SUCCESS;
}

static DWORD discover_verify_pin_ioctl(SCARDHANDLE hCard) {
    unsigned char buf[256];
    DWORD len = 0;
    LONG rc = SCardControl(hCard, CM_IOCTL_GET_FEATURE_REQUEST, NULL, 0,
                            buf, sizeof(buf), &len);
    if (rc != SCARD_S_SUCCESS) return 0;

    size_t i = 0;
    while (i + 1 < len) {
        unsigned char tag = buf[i];
        unsigned char tlen = buf[i + 1];
        if (tlen != 4 || i + 2 + tlen > len) break;
        if (tag == FEATURE_VERIFY_PIN_DIRECT) {
            return ((DWORD)buf[i + 2] << 24) | ((DWORD)buf[i + 3] << 16)
                 | ((DWORD)buf[i + 4] << 8) | (DWORD)buf[i + 5];
        }
        i += 2 + tlen;
    }
    return 0;
}

static LONG select_app(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pci,
                        const unsigned char *aid, size_t aid_len,
                        unsigned char *fci, size_t *fci_len,
                        unsigned char *sw1_out, unsigned char *sw2_out) {
    unsigned char cmd[32];
    size_t n = 0;
    cmd[n++] = 0x00; cmd[n++] = 0xA4; cmd[n++] = 0x04; cmd[n++] = 0x00;
    cmd[n++] = (unsigned char)aid_len;
    memcpy(cmd + n, aid, aid_len); n += aid_len;
    cmd[n++] = 0x00;
    unsigned char sw1 = 0, sw2 = 0;
    LONG rc = transmit(hCard, pci, cmd, n, fci, fci_len, &sw1, &sw2);
    if (sw1_out) *sw1_out = sw1;
    if (sw2_out) *sw2_out = sw2;
    return rc;
}

/* ============================== GPO / PDOL ============================== */

static void terminal_value(unsigned int tag, unsigned int length, unsigned char *out) {
    memset(out, 0, length);
    time_t now = time(NULL);
    struct tm t;
    localtime_s(&t, &now);
    switch (tag) {
        case 0x9F1A: if (length == 2) { out[0] = 0x00; out[1] = 0x12; } break;
        case 0x5F2A: if (length == 2) { out[0] = 0x00; out[1] = 0x12; } break;
        case 0x9F35: if (length == 1) out[0] = 0x22; break;
        case 0x9F33: if (length == 3) { out[0] = 0xE0; out[1] = 0xB8; out[2] = 0xC8; } break;
        case 0x9F40: if (length == 5) {
            unsigned char v[5] = { 0x60, 0x00, 0xF0, 0xA0, 0x01 };
            memcpy(out, v, 5);
        } break;
        case 0x9F02: if (length == 6) out[5] = 0x01; break;
        case 0x9C:   if (length == 1) out[0] = 0x00; break;
        case 0x9A:   if (length == 3) {
            char s[7]; sprintf(s, "%02d%02d%02d", t.tm_year % 100, t.tm_mon + 1, t.tm_mday);
            for (int i = 0; i < 3; i++)
                out[i] = (unsigned char)(((s[i * 2] - '0') << 4) | (s[i * 2 + 1] - '0'));
        } break;
        case 0x9F21: if (length == 3) {
            char s[7]; sprintf(s, "%02d%02d%02d", t.tm_hour, t.tm_min, t.tm_sec);
            for (int i = 0; i < 3; i++)
                out[i] = (unsigned char)(((s[i * 2] - '0') << 4) | (s[i * 2 + 1] - '0'));
        } break;
        case 0x9F37: for (unsigned int i = 0; i < length; i++) out[i] = (unsigned char)rand(); break;
    }
}

static size_t build_gpo(const unsigned char *fci, size_t fci_len, DWORD protocol,
                         unsigned char *cmd) {
    size_t pdol_len = 0;
    const unsigned char *pdol = find_tag(fci, fci_len, 0x9F38, &pdol_len);

    unsigned char data[128];
    size_t data_len = 0;
    if (pdol) {
        size_t i = 0;
        while (i < pdol_len) {
            unsigned int tag = pdol[i++];
            if ((tag & 0x1F) == 0x1F && i < pdol_len) tag = (tag << 8) | pdol[i++];
            if (i >= pdol_len) break;
            unsigned int length = pdol[i++];
            if (data_len + length > sizeof(data)) break;
            terminal_value(tag, length, data + data_len);
            data_len += length;
        }
    }

    size_t n = 0;
    cmd[n++] = 0x80; cmd[n++] = 0xA8; cmd[n++] = 0x00; cmd[n++] = 0x00;
    cmd[n++] = (unsigned char)(data_len + 2);
    cmd[n++] = 0x83; cmd[n++] = (unsigned char)data_len;
    memcpy(cmd + n, data, data_len);
    n += data_len;
    if (protocol == SCARD_PROTOCOL_T1) cmd[n++] = 0x00;
    return n;
}

/* ============================ PIN verify structure ============================ */

static size_t build_verify_payload(unsigned char *out, int min_digits, int max_digits) {
    static const unsigned char apdu[] = {
        0x00, 0x20, 0x00, 0x80, 0x08, 0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    size_t i = 0;
    out[i++] = 0x1E;
    out[i++] = 0x1E;
    out[i++] = 0x89;
    out[i++] = 0x47;
    out[i++] = 0x04;
    out[i++] = (unsigned char)max_digits;
    out[i++] = (unsigned char)min_digits;
    out[i++] = 0x02;
    out[i++] = 0x01;
    out[i++] = 0x09; out[i++] = 0x04;
    out[i++] = 0x00;
    out[i++] = 0x00; out[i++] = 0x00; out[i++] = 0x00;
    out[i++] = (unsigned char)sizeof(apdu); out[i++] = 0; out[i++] = 0; out[i++] = 0;
    memcpy(out + i, apdu, sizeof(apdu));
    i += sizeof(apdu);
    return i;
}

static int supports_plaintext_pin(record_t *recs, int n_recs) {
    for (int i = 0; i < n_recs; i++) {
        size_t vlen;
        const unsigned char *cvm = find_tag(recs[i].data, recs[i].len, 0x8E, &vlen);
        if (cvm && vlen >= 10) {
            for (size_t j = 8; j + 1 < vlen; j += 2) {
                unsigned int method = cvm[j] & 0x3F;
                if (method == 0x01 || method == 0x03) return 1;
            }
        }
    }
    return 0;
}

/* ============================== JSON status file ============================== */

typedef struct {
    int reader_detected;
    char reader_name[READER_NAME_CAP];
    int card_connected;
    int state_code;
    const char *state_label;
    const char *cam_status;
    int pin_ok;
    int has_pin_retry_attempts;
    int pin_retry_attempts;
    char tlv_hex[TLV_HEX_CAP];
    const char *expiry_date_raw;
    const char *expiry_date_iso;
    const char *pan;
    const char *note;
} status_t;

static char g_application_dir[MAX_PATH] = "";

static void json_escape(const char *in, char *out, size_t outsz) {
    size_t j = 0;
    for (size_t k = 0; in[k] && j + 2 < outsz; k++) {
        unsigned char c = (unsigned char)in[k];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else out[j++] = (char)c;
    }
    out[j] = 0;
}

static void write_status(const status_t *s) {
    char now[32];
    time_t t = time(NULL);
    struct tm tmv; localtime_s(&tmv, &t);
    strftime(now, sizeof(now), "%Y-%m-%dT%H:%M:%S", &tmv);

    char esc_dir[MAX_PATH * 2], esc_reader[READER_NAME_CAP * 2], esc_note[256], esc_tlv[TLV_HEX_CAP * 2];
    json_escape(g_application_dir, esc_dir, sizeof(esc_dir));
    json_escape(s->reader_name, esc_reader, sizeof(esc_reader));
    json_escape(s->note, esc_note, sizeof(esc_note));
    json_escape(s->tlv_hex, esc_tlv, sizeof(esc_tlv));

    if (!CreateDirectoryA(OUTPUT_DIR_PATH, NULL)) {
        DWORD dir_err = GetLastError();
        if (dir_err != ERROR_ALREADY_EXISTS) {
            fprintf(stderr, "CreateDirectoryA failed (%lu)\n", (unsigned long)dir_err);
            fflush(stderr);
            return;
        }
    }

    char tmp_path[MAX_PATH + 32];
    sprintf(tmp_path, "%s.%lu.tmp", OUTPUT_JSON_PATH, (unsigned long)GetCurrentProcessId());
    FILE *f = fopen(tmp_path, "w");
    if (!f) {
        perror("fopen tmp_path failed");
        fflush(stderr);
        return;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"generated_at\": \"%s\",\n", now);
    fprintf(f, "  \"application_dir\": \"%s\",\n", esc_dir);
    fprintf(f, "  \"reader_detected\": %s,\n", s->reader_detected ? "true" : "false");
    fprintf(f, "  \"reader_name\": \"%s\",\n", esc_reader);
    fprintf(f, "  \"card_connected\": %s,\n", s->card_connected ? "true" : "false");
    fprintf(f, "  \"state_code\": %d,\n", s->state_code);
    fprintf(f, "  \"state_label\": \"%s\",\n", s->state_label);
    if (s->cam_status) fprintf(f, "  \"cam_status\": \"%s\",\n", s->cam_status);
    else fprintf(f, "  \"cam_status\": null,\n");
    fprintf(f, "  \"pin_ok\": %s,\n", s->pin_ok ? "true" : "false");
    if (s->has_pin_retry_attempts)
        fprintf(f, "  \"pin_retry_attemps\": %d,\n", s->pin_retry_attempts);
    else
        fprintf(f, "  \"pin_retry_attemps\": null,\n");
    fprintf(f, "  \"tlv_hex\": \"%s\",\n", esc_tlv);
    fprintf(f, "  \"expiry_date_raw\": \"%s\",\n", s->expiry_date_raw);
    fprintf(f, "  \"expiry_date_iso\": \"%s\",\n", s->expiry_date_iso);
    fprintf(f, "  \"pan\": \"%s\",\n", s->pan);
    fprintf(f, "  \"note\": \"%s\"\n", esc_note);
    fprintf(f, "}\n");
    fclose(f);

    int moved = 0;
    for (int attempt = 0; attempt < 5; attempt++) {
        if (MoveFileExA(tmp_path, OUTPUT_JSON_PATH, MOVEFILE_REPLACE_EXISTING)) {
            moved = 1;
            break;
        }
        Sleep(50);
    }
    if (!moved) {
        fprintf(stderr, "MoveFileExA failed (%lu)\n", (unsigned long)GetLastError());
        fflush(stderr);
        DeleteFileA(tmp_path);
    }
}

static void write_reader_not_detected(void) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = 0;
    s.card_connected = 0;
    s.state_code = 1;
    s.state_label = "Reader not detected";
    s.cam_status = NULL;
    s.pin_ok = 0;
    s.has_pin_retry_attempts = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Reader not detected";
    write_status(&s);
}

static void write_reader_detected(const char *reader_name) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = 1;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 0;
    s.state_code = 2;
    s.state_label = "Reader detected";
    s.cam_status = NULL;
    s.pin_ok = 0;
    s.has_pin_retry_attempts = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Reader detected, waiting for card";
    write_status(&s);
}

static void write_card_timeout(const char *reader_name) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = 1;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 0;
    s.state_code = 5;
    s.state_label = "Card timeout";
    s.cam_status = NULL;
    s.pin_ok = 0;
    s.has_pin_retry_attempts = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Timed out waiting for card";
    write_status(&s);
}

static void write_read_error(int reader_detected, const char *reader_name) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = reader_detected;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 1;
    s.state_code = 10;
    s.state_label = "Read error";
    s.cam_status = NULL;
    s.pin_ok = 0;
    s.has_pin_retry_attempts = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Card read error";
    write_status(&s);
}

static void write_removed(int reader_detected, const char *reader_name) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = reader_detected;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 0;
    s.state_code = 4;
    s.state_label = "Card removed from reader";
    s.cam_status = NULL;
    s.pin_ok = 0;
    s.has_pin_retry_attempts = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Card removed from reader";
    write_status(&s);
}

/* ============================== Card processing ============================== */

static int query_pin_tries(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pci,
                           int *tries_out, LONG *rc_out) {
    unsigned char tc[261]; size_t tc_len = 0; unsigned char sw1t = 0, sw2t = 0;
    unsigned char get_tries[] = { 0x80, 0xCA, 0x9F, 0x17, 0x00 };
    LONG rc = transmit(hCard, pci, get_tries, 5, tc, &tc_len, &sw1t, &sw2t);
    if (rc_out) *rc_out = rc;
    if (rc != SCARD_S_SUCCESS || sw1t != 0x90 || sw2t != 0x00) return 0;

    size_t vlen = 0;
    const unsigned char *v = find_tag(tc, tc_len, 0x9F17, &vlen);
    if (v && vlen >= 1) {
        *tries_out = (int)v[0];
        return 1;
    }
    if (tc_len >= 4) {
        *tries_out = (int)tc[3];
        return 1;
    }
    return 0;
}

static void process_card(SCARDHANDLE hCard, DWORD protocol, int reader_detected,
                          const char *reader_name) {
    const SCARD_IO_REQUEST *pci = (protocol == SCARD_PROTOCOL_T1) ? SCARD_PCI_T1 : SCARD_PCI_T0;
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = reader_detected;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 1;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";

    unsigned char aid[16];
    int aid_len = hex_to_bytes(LIVRET_AID_HEX, aid);
    unsigned char fci[256]; size_t fci_len = 0;
    unsigned char sw1 = 0, sw2 = 0;

    LONG rc = select_app(hCard, pci, aid, aid_len, fci, &fci_len, &sw1, &sw2);
    if (rc == SCARD_W_REMOVED_CARD) return;
    if (rc != SCARD_S_SUCCESS || sw1 != 0x90 || sw2 != 0x00) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    unsigned char gpo_cmd[140];
    size_t gpo_cmd_len = build_gpo(fci, fci_len, protocol, gpo_cmd);
    unsigned char gpo[261]; size_t gpo_len = 0;
    rc = transmit(hCard, pci, gpo_cmd, gpo_cmd_len, gpo, &gpo_len, &sw1, &sw2);
    if (rc == SCARD_W_REMOVED_CARD) return;
    if (rc != SCARD_S_SUCCESS || sw1 != 0x90 || sw2 != 0x00) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    size_t afl_len = 0; const unsigned char *afl = NULL;
    if (gpo_len >= 4 && gpo[0] == 0x80) { afl = gpo + 4; afl_len = gpo_len - 4; }
    else afl = find_tag(gpo, gpo_len, 0x94, &afl_len);
    if (!afl || afl_len < 4) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    record_t recs[MAX_RECORDS]; int n_recs = 0;
    for (size_t i = 0; i + 3 < afl_len && n_recs < MAX_RECORDS; i += 4) {
        unsigned char sfi = afl[i] >> 3;
        for (unsigned char rec = afl[i + 1]; rec <= afl[i + 2] && n_recs < MAX_RECORDS; rec++) {
            unsigned char cmd[5] = { 0x00, 0xB2, rec, (unsigned char)((sfi << 3) | 4), 0x00 };
            unsigned char sw1r = 0, sw2r = 0;
            LONG rrc = transmit(hCard, pci, cmd, 5, recs[n_recs].data, &recs[n_recs].len,
                                &sw1r, &sw2r);
            if (rrc == SCARD_W_REMOVED_CARD) return;
            if (rrc == SCARD_S_SUCCESS && sw1r == 0x90 && sw2r == 0x00)
                n_recs++;
        }
    }

    static char pan_buf[40], raw_buf[8], iso_buf[12];
    strcpy(pan_buf, ""); strcpy(raw_buf, ""); strcpy(iso_buf, "");

    size_t vlen = 0;
    const unsigned char *v = find_tag_any(recs, n_recs, 0x5A, &vlen);
    if (v && vlen <= 19) {
        char hex[41]; hex_string(v, vlen, hex);
        size_t n = strlen(hex);
        while (n > 0 && hex[n - 1] == 'F') n--;
        hex[n] = 0;
        strcpy(pan_buf, hex);
    }
    v = find_tag_any(recs, n_recs, 0x5F24, &vlen);
    if (v && vlen == 3) {
        hex_string(v, 3, raw_buf);
        sprintf(iso_buf, "20%.2s-%.2s-%.2s", raw_buf, raw_buf + 2, raw_buf + 4);
    }
    s.pan = pan_buf; s.expiry_date_raw = raw_buf; s.expiry_date_iso = iso_buf;
    s.cam_status = "ok";

    if (!supports_plaintext_pin(recs, n_recs)) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    int tries_remaining = -1;
    LONG tries_rc = SCARD_S_SUCCESS;
    int tries_known = query_pin_tries(hCard, pci, &tries_remaining, &tries_rc);
    if (tries_rc == SCARD_W_REMOVED_CARD) return;

    if (tries_known && tries_remaining == 0) {
        s.state_code = 13;
        s.state_label = "Card blocked";
        s.pin_ok = 0;
        s.has_pin_retry_attempts = 1;
        s.pin_retry_attempts = 0;
        s.tlv_hex[0] = 0;
        s.note = "Card blocked: no PIN attempts left";
        write_status(&s);
        return;
    }

    DWORD verify_ioctl = discover_verify_pin_ioctl(hCard);
    if (verify_ioctl == 0) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    /* CNEP card read and data fetched; notify before waiting for PIN entry. */
    s.state_code = 6;
    s.state_label = "Card detected";
    s.pin_ok = 0;
    s.tlv_hex[0] = 0;
    if (tries_known) {
        s.has_pin_retry_attempts = 1;
        s.pin_retry_attempts = tries_remaining;
    } else {
        s.has_pin_retry_attempts = 0;
    }
    s.note = "Card detected, waiting for PIN";
    write_status(&s);

    unsigned char payload[64];
    size_t payload_len = build_verify_payload(payload, PIN_MIN_DIGITS, PIN_MAX_DIGITS);
    unsigned char resp[32]; DWORD resp_len = sizeof(resp);
    rc = SCardControl(hCard, verify_ioctl, payload, (DWORD)payload_len,
                      resp, sizeof(resp), &resp_len);

    if (rc == SCARD_W_REMOVED_CARD) return;
    if (rc != SCARD_S_SUCCESS || resp_len < 2) {
        write_read_error(reader_detected, reader_name);
        return;
    }

    unsigned char psw1 = resp[resp_len - 2], psw2 = resp[resp_len - 1];
    if (psw1 == 0x90 && psw2 == 0x00) {
        s.state_code = 3;
        s.state_label = "PIN verified";
        s.pin_ok = 1;
        collect_tlv_hex(recs, n_recs, s.tlv_hex, sizeof(s.tlv_hex));

        int post_tries = -1;
        LONG post_rc = SCARD_S_SUCCESS;
        if (query_pin_tries(hCard, pci, &post_tries, &post_rc)) {
            s.has_pin_retry_attempts = 1;
            s.pin_retry_attempts = post_tries;
        } else if (tries_known) {
            s.has_pin_retry_attempts = 1;
            s.pin_retry_attempts = tries_remaining;
        } else {
            s.has_pin_retry_attempts = 0;
        }
        s.note = "Automatic reading completed successfully";
        write_status(&s);
    } else if (psw1 == 0x63 && (psw2 & 0xF0) == 0xC0) {
        int left = (int)(psw2 & 0x0F);
        s.pin_ok = 0;
        s.tlv_hex[0] = 0;
        s.has_pin_retry_attempts = 1;
        s.pin_retry_attempts = left;
        if (left == 0) {
            s.state_code = 13;
            s.state_label = "Card blocked";
            s.note = "Card blocked: no PIN attempts left";
        } else {
            s.state_code = 12;
            s.state_label = "Incorrect PIN";
            s.note = "Incorrect PIN";
        }
        write_status(&s);
    } else if ((psw1 == 0x69 && psw2 == 0x83) || (psw1 == 0x69 && psw2 == 0x84)) {
        s.state_code = 13;
        s.state_label = "Card blocked";
        s.pin_ok = 0;
        s.tlv_hex[0] = 0;
        s.has_pin_retry_attempts = 1;
        s.pin_retry_attempts = 0;
        s.note = "Card blocked: no PIN attempts left";
        write_status(&s);
    } else if (psw1 == 0x64 && psw2 == 0x01) {
        s.state_code = 14;
        s.state_label = "PIN entry cancelled";
        s.pin_ok = 0;
        s.tlv_hex[0] = 0;
        s.has_pin_retry_attempts = 0;
        s.note = "Cancel button pressed on PIN pad";
        write_status(&s);
    } else if (psw1 == 0x64 && psw2 == 0x00) {
        s.state_code = 14;
        s.state_label = "PIN entry cancelled";
        s.pin_ok = 0;
        s.tlv_hex[0] = 0;
        s.has_pin_retry_attempts = 0;
        s.note = "PIN entry timed out on PIN pad";
        write_status(&s);
    } else {
        write_read_error(reader_detected, reader_name);
    }
}

/* ================================== Main ================================== */

static void compute_application_dir(void) {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, sizeof(path));
    char *slash = strrchr(path, '\\');
    if (slash) *slash = 0;
    strncpy(g_application_dir, path, sizeof(g_application_dir) - 1);
}

int main(void) {
    srand((unsigned int)time(NULL));
    compute_application_dir();
    fprintf(stderr, "Started. application_dir = %s\n", g_application_dir);
    fflush(stderr);

    int reported_not_detected = 0;

    for (;;) {
        SCARDCONTEXT hContext = 0;
        LONG ctx_rc = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &hContext);
        fprintf(stderr, "SCardEstablishContext returned 0x%08lX\n", (unsigned long)ctx_rc);
        fflush(stderr);
        if (ctx_rc != SCARD_S_SUCCESS) {
            if (!reported_not_detected) {
                write_reader_not_detected();
                reported_not_detected = 1;
            }
            Sleep(RECONNECT_DELAY_MS);
            continue;
        }

        char reader_name[READER_NAME_CAP] = "";
        while (reader_name[0] == 0) {
            char readers[1024];
            DWORD readers_len = sizeof(readers);
            LONG list_rc = SCardListReadersA(hContext, NULL, readers, &readers_len);
            if (list_rc == SCARD_S_SUCCESS) {
                for (char *p = readers; *p; p += strlen(p) + 1) {
                    if (strstr(p, READER_NAME_HINT)) {
                        strncpy(reader_name, p, sizeof(reader_name) - 1);
                        reader_name[sizeof(reader_name) - 1] = 0;
                        break;
                    }
                }
            } else if (list_rc == SCARD_E_NO_READERS_AVAILABLE ||
                       list_rc == SCARD_E_SERVICE_STOPPED ||
                       list_rc == SCARD_E_INVALID_HANDLE) {
                if (!reported_not_detected) {
                    write_reader_not_detected();
                    reported_not_detected = 1;
                }
                break;
            }

            if (reader_name[0] == 0) {
                if (!reported_not_detected) {
                    write_reader_not_detected();
                    reported_not_detected = 1;
                }
                fprintf(stderr, "Reader containing \"%s\" not found yet, retrying...\n",
                        READER_NAME_HINT);
                fflush(stderr);
                Sleep(RECONNECT_DELAY_MS);
            }
        }

        if (reader_name[0] == 0) {
            SCardReleaseContext(hContext);
            Sleep(RECONNECT_DELAY_MS);
            continue;
        }

        /* Allow USB/PC/SC enumeration to settle after plug/replug. */
        Sleep(500);
        reported_not_detected = 0;
        fprintf(stderr, "Using reader: %s\n", reader_name);
        fflush(stderr);

        SCARD_READERSTATEA state;
        memset(&state, 0, sizeof(state));
        state.szReader = reader_name;
        state.dwCurrentState = SCARD_STATE_UNAWARE;

        int card_present = 0;
        int reader_lost = 0;
        int reported_reader_ready = 0;
        int in_card_timeout = 0;

        while (!reader_lost) {
            DWORD wait_ms = (!reported_reader_ready) ? 0
                            : (card_present ? INFINITE : CARD_WAIT_TIMEOUT_MS);
            LONG rc = SCardGetStatusChange(hContext, wait_ms, &state, 1);

            if (rc == SCARD_E_TIMEOUT) {
                if (!card_present) {
                    if (!in_card_timeout) {
                        write_card_timeout(reader_name);
                        in_card_timeout = 1;
                    } else {
                        write_reader_detected(reader_name);
                        in_card_timeout = 0;
                    }
                }
                continue;
            }

            if (rc != SCARD_S_SUCCESS) {
                fprintf(stderr, "SCardGetStatusChange failed (0x%08lX), resetting context...\n",
                        (unsigned long)rc);
                fflush(stderr);
                write_reader_not_detected();
                reported_not_detected = 1;
                reader_lost = 1;
                break;
            }

            if (state.dwEventState & (SCARD_STATE_UNKNOWN | SCARD_STATE_UNAVAILABLE)) {
                fprintf(stderr, "Reader state lost (0x%08lX), resetting context...\n",
                        (unsigned long)state.dwEventState);
                fflush(stderr);
                write_reader_not_detected();
                reported_not_detected = 1;
                reader_lost = 1;
                break;
            }

            int now_present = (state.dwEventState & SCARD_STATE_PRESENT) != 0;

            if (now_present && !card_present) {
                card_present = 1;
                reported_reader_ready = 1;
                in_card_timeout = 0;

                if (state.dwEventState & SCARD_STATE_MUTE) {
                    write_read_error(1, reader_name);
                } else {
                    SCARDHANDLE hCard = 0;
                    DWORD protocol = 0;
                    rc = SCardConnect(hContext, reader_name, SCARD_SHARE_SHARED,
                                       SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &hCard, &protocol);
                    if (rc == SCARD_S_SUCCESS) {
                        LONG tx_rc = SCardBeginTransaction(hCard);
                        if (tx_rc == SCARD_W_RESET_CARD) {
                            LONG recon_rc = SCardReconnect(hCard, SCARD_SHARE_SHARED,
                                                           SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                                                           SCARD_LEAVE_CARD, &protocol);
                            if (recon_rc == SCARD_S_SUCCESS)
                                tx_rc = SCardBeginTransaction(hCard);
                            else
                                tx_rc = recon_rc;
                        }

                        if (tx_rc == SCARD_S_SUCCESS) {
                            process_card(hCard, protocol, 1, reader_name);
                            SCardEndTransaction(hCard, SCARD_LEAVE_CARD);
                        } else if (tx_rc != SCARD_W_REMOVED_CARD) {
                            write_read_error(1, reader_name);
                        }
                        SCardDisconnect(hCard, SCARD_LEAVE_CARD);
                    } else if (rc != SCARD_W_REMOVED_CARD) {
                        write_read_error(1, reader_name);
                    }
                }
            } else if (!now_present && card_present) {
                card_present = 0;
                in_card_timeout = 0;
                write_removed(1, reader_name);
            } else if (!now_present && !card_present && !reported_reader_ready) {
                reported_reader_ready = 1;
                in_card_timeout = 0;
                write_reader_detected(reader_name);
            }

            state.dwCurrentState = state.dwEventState;
        }

        SCardReleaseContext(hContext);
        Sleep(RECONNECT_DELAY_MS);
    }

    return 0;
}