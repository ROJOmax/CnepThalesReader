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

#define OUTPUT_JSON_PATH   "D:\\CLIENT"
#define READER_NAME_HINT   "CT7"            /* substring to pick the reader */
#define LIVRET_AID_HEX     "A000000520"      /* the only application read */
#define PIN_MIN_DIGITS     4
#define PIN_MAX_DIGITS     4                 /* LIVRET EPARGNE PIN is 4 digits */
#define RECONNECT_DELAY_MS 2000               /* retry delay when reader is gone */

/* ------------------------------------------------------------------------ */

/* The control code for FEATURE_VERIFY_PIN_DIRECT is assigned by the
 * reader's driver and can differ between machines, even with the same
 * reader model — it is NOT safe to hardcode. What IS fixed by the PC/SC
 * Part 10 spec is the control code used to ASK the driver for its feature
 * list (CM_IOCTL_GET_FEATURE_REQUEST). So every session queries the
 * driver for the real VERIFY_PIN_DIRECT code instead of assuming one. */
/* SCARD_CTL_CODE is already defined correctly by winscard.h/winsmcrd.h;
 * reuse it rather than redefine it. */
#define CM_IOCTL_GET_FEATURE_REQUEST SCARD_CTL_CODE(3400)
#define FEATURE_VERIFY_PIN_DIRECT 0x06

#define MAX_RECORDS 16
#define MAX_RECORD_LEN 260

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

    if (buflen == 2 && buf[0] == 0x6C) {              /* wrong Le: resend */
        cmd[apdu_len - 1] = buf[1];
        buflen = sizeof(buf);
        rc = SCardTransmit(hCard, pci, cmd, (DWORD)apdu_len, NULL, buf, &buflen);
        if (rc != SCARD_S_SUCCESS) return rc;
    }

    unsigned char total_buf[2048];
    size_t total = buflen;
    memcpy(total_buf, buf, buflen);

    while (total >= 2 && total_buf[total - 2] == 0x61) {   /* more data waiting */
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

/* Asks the reader's driver which control code to use for
 * FEATURE_VERIFY_PIN_DIRECT on THIS machine. Returns 0 if the reader
 * doesn't support it at all. */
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

static int select_app(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pci,
                       const unsigned char *aid, size_t aid_len,
                       unsigned char *fci, size_t *fci_len) {
    unsigned char cmd[32];
    size_t n = 0;
    cmd[n++] = 0x00; cmd[n++] = 0xA4; cmd[n++] = 0x04; cmd[n++] = 0x00;
    cmd[n++] = (unsigned char)aid_len;
    memcpy(cmd + n, aid, aid_len); n += aid_len;
    cmd[n++] = 0x00;
    unsigned char sw1, sw2;
    LONG rc = transmit(hCard, pci, cmd, n, fci, fci_len, &sw1, &sw2);
    return rc == SCARD_S_SUCCESS && sw1 == 0x90 && sw2 == 0x00;
}

/*
 * ---------------------------------------------------------------------
 * Multi-application discovery (reads the card's own payment directory,
 * then falls back to a list of known AIDs). This build only ever reads
 * LIVRET EPARGNE, so this function is kept for reference and is not
 * compiled in. To support other applications again:
 *   1. Change "#if 0" below to "#if 1".
 *   2. In process_card(), replace the direct select_app(..., LIVRET_AID, ...)
 *      call with a call to find_application(...) instead.
 * ---------------------------------------------------------------------
 */
#if 0
static const char *KNOWN_AIDS[] = {
    "A000000520",      /* LIVRET EPARGNE */
    "A0000002802010"   /* test application */
};
#define NUM_KNOWN_AIDS (sizeof(KNOWN_AIDS) / sizeof(KNOWN_AIDS[0]))

/* Finds an application to use: the card's own payment directory first,
 * then the AIDs listed in KNOWN_AIDS. Returns 1 and fills aid/fci on success. */
static int find_application(SCARDHANDLE hCard, const SCARD_IO_REQUEST *pci,
                             unsigned char *aid_out, size_t *aid_len,
                             unsigned char *fci_out, size_t *fci_len) {
    unsigned char dir_fci[256]; size_t dir_len;
    unsigned char pse[] = "1PAY.SYS.DDF01";
    if (select_app(hCard, pci, pse, strlen((char *)pse), dir_fci, &dir_len)) {
        size_t vlen;
        const unsigned char *sfiv = find_tag(dir_fci, dir_len, 0x88, &vlen);
        if (sfiv && vlen == 1) {
            unsigned char sfi = sfiv[0];
            unsigned char best_aid[16] = { 0 }; size_t best_aid_len = 0;
            int best_priority = 999;
            for (int rec = 1; rec <= 16; rec++) {
                unsigned char cmd[5] = { 0x00, 0xB2, (unsigned char)rec,
                                          (unsigned char)((sfi << 3) | 4), 0x00 };
                unsigned char data[256]; size_t dlen; unsigned char sw1, sw2;
                if (transmit(hCard, pci, cmd, 5, data, &dlen, &sw1, &sw2) != SCARD_S_SUCCESS
                    || sw1 != 0x90 || sw2 != 0x00) break;
                const unsigned char *body = find_tag(data, dlen, 0x70, &vlen);
                if (!body) continue;
                size_t i = 0;
                while (i + 1 < vlen) {
                    unsigned char tag = body[i], length = body[i + 1];
                    size_t off = i + 2;
                    if (length == 0x81 && off < vlen) { length = body[off]; off++; }
                    if (off + length > vlen) break;
                    if (tag == 0x61) {
                        size_t alen;
                        const unsigned char *a = find_tag(body + off, length, 0x4F, &alen);
                        const unsigned char *p = find_tag(body + off, length, 0x87, &vlen);
                        int priority = p ? p[0] & 0x0F : 15;
                        if (a && priority < best_priority) {
                            memcpy(best_aid, a, alen); best_aid_len = alen;
                            best_priority = priority;
                        }
                    }
                    i = off + length;
                }
            }
            if (best_aid_len) {
                memcpy(aid_out, best_aid, best_aid_len); *aid_len = best_aid_len;
                return select_app(hCard, pci, best_aid, best_aid_len, fci_out, fci_len);
            }
        }
    }
    for (size_t k = 0; k < NUM_KNOWN_AIDS; k++) {
        unsigned char aid[16];
        int n = hex_to_bytes(KNOWN_AIDS[k], aid);
        if (select_app(hCard, pci, aid, n, fci_out, fci_len)) {
            memcpy(aid_out, aid, n); *aid_len = n;
            return 1;
        }
    }
    return 0;
}
#endif /* multi-application discovery, currently unused */

/* ============================== GPO / PDOL ============================== */

/* Fills in one PDOL-requested tag with realistic terminal data for Algeria.
 * Unknown tags, or a length that doesn't match, are sent as zeros. */
static void terminal_value(unsigned int tag, unsigned int length, unsigned char *out) {
    memset(out, 0, length);
    time_t now = time(NULL);
    struct tm t;
    localtime_s(&t, &now);
    switch (tag) {
        case 0x9F1A: if (length == 2) { out[0] = 0x00; out[1] = 0x12; } break; /* Algeria */
        case 0x5F2A: if (length == 2) { out[0] = 0x00; out[1] = 0x12; } break; /* DZD */
        case 0x9F35: if (length == 1) out[0] = 0x22; break;
        case 0x9F33: if (length == 3) { out[0] = 0xE0; out[1] = 0xB8; out[2] = 0xC8; } break;
        case 0x9F40: if (length == 5) {
            unsigned char v[5] = { 0x60, 0x00, 0xF0, 0xA0, 0x01 };
            memcpy(out, v, 5);
        } break;
        case 0x9F02: if (length == 6) out[5] = 0x01; break; /* no real payment is made */
        case 0x9C:   if (length == 1) out[0] = 0x00; break; /* purchase */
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
        /* 9F03, 95, and anything else: zeros, already set above */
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
    out[i++] = 0x1E;                    /* bTimerOut */
    out[i++] = 0x1E;                    /* bTimerOut2 */
    out[i++] = 0x89;                    /* bmFormatString: BCD, offset 1 byte */
    out[i++] = 0x47;                    /* bmPINBlockString: 4-bit length, 7-byte PIN area */
    out[i++] = 0x04;                    /* bmPINLengthFormat: bit offset 4 */
    out[i++] = (unsigned char)max_digits;
    out[i++] = (unsigned char)min_digits;
    out[i++] = 0x02;                    /* bEntryValidationCondition: OK key */
    out[i++] = 0x01;                    /* bNumberMessage */
    out[i++] = 0x09; out[i++] = 0x04;   /* wLangId 0x0409 */
    out[i++] = 0x00;                    /* bMsgIndex */
    out[i++] = 0x00; out[i++] = 0x00; out[i++] = 0x00; /* bTeoPrologue */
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
    char reader_name[64];
    int card_connected;
    int state_code;
    const char *state_label;
    const char *cam_status;      /* NULL writes JSON null */
    int pin_ok;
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

/* Overwrites the one status file in place. This is the only place that
 * writes it, so every event in the sequence goes through here. */
static void write_status(const status_t *s) {
    char now[32];
    time_t t = time(NULL);
    struct tm tmv; localtime_s(&tmv, &t);
    strftime(now, sizeof(now), "%Y-%m-%dT%H:%M:%S", &tmv);

    char esc_dir[MAX_PATH * 2], esc_reader[128], esc_note[256];
    json_escape(g_application_dir, esc_dir, sizeof(esc_dir));
    json_escape(s->reader_name, esc_reader, sizeof(esc_reader));
    json_escape(s->note, esc_note, sizeof(esc_note));

    /* Write to a temp file first, then replace: a reader of this file never
     * sees a half-written JSON document. */
    char tmp_path[MAX_PATH + 8];
    sprintf(tmp_path, "%s.tmp", OUTPUT_JSON_PATH);
    FILE *f = fopen(tmp_path, "w");
    if (!f) return;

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
    fprintf(f, "  \"tlv_hex\": \"\",\n");            /* not populated yet, by design */
    fprintf(f, "  \"expiry_date_raw\": \"%s\",\n", s->expiry_date_raw);
    fprintf(f, "  \"expiry_date_iso\": \"%s\",\n", s->expiry_date_iso);
    fprintf(f, "  \"pan\": \"%s\",\n", s->pan);
    fprintf(f, "  \"note\": \"%s\"\n", esc_note);
    fprintf(f, "}\n");
    fclose(f);

    /* MoveFileEx with REPLACE_EXISTING atomically swaps the file in place. */
    MoveFileExA(tmp_path, OUTPUT_JSON_PATH, MOVEFILE_REPLACE_EXISTING);
}

/* ============================== Card processing ============================== */

/* One full read-and-verify pass for a card that was just inserted.
 * Writes exactly one status (state 3, 10, or 12) before returning. */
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
    unsigned char fci[256]; size_t fci_len;

    if (!select_app(hCard, pci, aid, aid_len, fci, &fci_len)) {
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    unsigned char gpo_cmd[140];
    size_t gpo_cmd_len = build_gpo(fci, fci_len, protocol, gpo_cmd);
    unsigned char gpo[261]; size_t gpo_len; unsigned char sw1, sw2;
    if (transmit(hCard, pci, gpo_cmd, gpo_cmd_len, gpo, &gpo_len, &sw1, &sw2) != SCARD_S_SUCCESS
        || sw1 != 0x90 || sw2 != 0x00) {
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    size_t afl_len; const unsigned char *afl;
    if (gpo[0] == 0x80) { afl = gpo + 4; afl_len = gpo_len - 4; }
    else afl = find_tag(gpo, gpo_len, 0x94, &afl_len);
    if (!afl) {
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    record_t recs[MAX_RECORDS]; int n_recs = 0;
    for (size_t i = 0; i + 3 < afl_len && n_recs < MAX_RECORDS; i += 4) {
        unsigned char sfi = afl[i] >> 3;
        for (unsigned char rec = afl[i + 1]; rec <= afl[i + 2] && n_recs < MAX_RECORDS; rec++) {
            unsigned char cmd[5] = { 0x00, 0xB2, rec, (unsigned char)((sfi << 3) | 4), 0x00 };
            unsigned char sw1r, sw2r;
            if (transmit(hCard, pci, cmd, 5, recs[n_recs].data, &recs[n_recs].len,
                         &sw1r, &sw2r) == SCARD_S_SUCCESS && sw1r == 0x90 && sw2r == 0x00)
                n_recs++;
        }
    }

    /* PAN and expiry, kept in static buffers so they can be reused after
     * the record buffers would otherwise go out of scope. */
    static char pan_buf[40], raw_buf[8], iso_buf[12];
    strcpy(pan_buf, ""); strcpy(raw_buf, ""); strcpy(iso_buf, "");

    size_t vlen;
    const unsigned char *v = find_tag_any(recs, n_recs, 0x5A, &vlen);
    if (v) {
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
    s.cam_status = "ok";   /* reached here: SELECT, GPO and records all succeeded */

    if (!supports_plaintext_pin(recs, n_recs)) {
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    unsigned char tc[261]; size_t tc_len; unsigned char sw1t, sw2t;
    unsigned char get_tries[] = { 0x80, 0xCA, 0x9F, 0x17, 0x00 };
    int tries_known = 0, tries_remaining = -1;
    if (transmit(hCard, pci, get_tries, 5, tc, &tc_len, &sw1t, &sw2t) == SCARD_S_SUCCESS
        && sw1t == 0x90 && sw2t == 0x00 && tc_len >= 4) {
        tries_known = 1; tries_remaining = tc[3];
    }

    if (tries_known && tries_remaining == 0) {
        /* Card already blocked: never send VERIFY. No separate "blocked"
         * state exists in this schema, so this is reported as PIN incorrect. */
        s.state_code = 12; s.state_label = "PIN incorrect";
        s.pin_ok = 0; s.note = "PIN incorrect";
        write_status(&s);
        return;
    }

    DWORD verify_ioctl = discover_verify_pin_ioctl(hCard);
    if (verify_ioctl == 0) {
        /* This reader/driver doesn't expose secure PIN entry at all. */
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    unsigned char payload[64];
    size_t payload_len = build_verify_payload(payload, PIN_MIN_DIGITS, PIN_MAX_DIGITS);
    unsigned char resp[32]; DWORD resp_len = sizeof(resp);
    LONG rc = SCardControl(hCard, verify_ioctl, payload, (DWORD)payload_len,
                            resp, sizeof(resp), &resp_len);

    if (rc != SCARD_S_SUCCESS || resp_len < 2) {
        s.state_code = 10; s.state_label = "Erreur de lecture";
        s.cam_status = NULL; s.pin_ok = 0; s.note = "Erreur de lecture carte";
        write_status(&s);
        return;
    }

    unsigned char psw1 = resp[resp_len - 2], psw2 = resp[resp_len - 1];
    if (psw1 == 0x90 && psw2 == 0x00) {
        s.state_code = 3; s.state_label = "PIN v\xE9rifi\xE9";
        s.pin_ok = 1; s.note = "Lecture automatique termin\xE9""e avec succ\xE8s";
    } else {
        s.state_code = 12; s.state_label = "PIN incorrect";
        s.pin_ok = 0; s.note = "PIN incorrect";
    }
    write_status(&s);
}

static void write_removed(int reader_detected, const char *reader_name) {
    status_t s; memset(&s, 0, sizeof(s));
    s.reader_detected = reader_detected;
    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
    s.card_connected = 0;
    s.state_code = 4; s.state_label = "Carte retir\xE9""e du lecteur";
    s.cam_status = NULL; s.pin_ok = 0;
    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
    s.note = "Carte retir\xE9""e du lecteur";
    write_status(&s);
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

    SCARDCONTEXT hContext;
    LONG ctx_rc = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &hContext);
    fprintf(stderr, "SCardEstablishContext returned 0x%08lX\n", (unsigned long)ctx_rc);
    fflush(stderr);
    if (ctx_rc != SCARD_S_SUCCESS)
        return 1;

    for (;;) {
        /* Find the reader. Retry quietly if it isn't there: "reader not
         * detected" is not one of the states this file reports. */
        char readers[1024]; DWORD readers_len = sizeof(readers);
        char reader_name[64] = "";
        while (reader_name[0] == 0) {
            readers_len = sizeof(readers);
            if (SCardListReadersA(hContext, NULL, readers, &readers_len) == SCARD_S_SUCCESS) {
                for (char *p = readers; *p; p += strlen(p) + 1) {
                    if (strstr(p, READER_NAME_HINT)) {
                        strncpy(reader_name, p, sizeof(reader_name) - 1);
                        break;
                    }
                }
            }
            if (reader_name[0] == 0) {
                fprintf(stderr, "Reader containing \"%s\" not found yet, retrying...\n",
                        READER_NAME_HINT);
                fflush(stderr);
                Sleep(RECONNECT_DELAY_MS);
            }
        }
        fprintf(stderr, "Using reader: %s\n", reader_name);
        fflush(stderr);

        SCARD_READERSTATEA state;
        memset(&state, 0, sizeof(state));
        state.szReader = reader_name;
        state.dwCurrentState = SCARD_STATE_UNAWARE;

        int card_present = 0;
        int reader_lost = 0;

        while (!reader_lost) {
            LONG rc = SCardGetStatusChange(hContext, INFINITE, &state, 1);
            if (rc != SCARD_S_SUCCESS) { reader_lost = 1; break; }

            if (state.dwEventState & SCARD_STATE_UNKNOWN) { reader_lost = 1; break; }

            int now_present = (state.dwEventState & SCARD_STATE_PRESENT) != 0;

            if (now_present && !card_present) {
                card_present = 1;
                SCARDHANDLE hCard; DWORD protocol;
                rc = SCardConnect(hContext, reader_name, SCARD_SHARE_SHARED,
                                   SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &hCard, &protocol);
                if (rc == SCARD_S_SUCCESS) {
                    SCardBeginTransaction(hCard);
                    process_card(hCard, protocol, 1, reader_name);
                    SCardEndTransaction(hCard, SCARD_LEAVE_CARD);
                    SCardDisconnect(hCard, SCARD_LEAVE_CARD);
                } else {
                    status_t s; memset(&s, 0, sizeof(s));
                    s.reader_detected = 1;
                    strncpy(s.reader_name, reader_name, sizeof(s.reader_name) - 1);
                    s.card_connected = 1;
                    s.state_code = 10; s.state_label = "Erreur de lecture";
                    s.cam_status = NULL; s.pin_ok = 0;
                    s.expiry_date_raw = ""; s.expiry_date_iso = ""; s.pan = "";
                    s.note = "Erreur de lecture carte";
                    write_status(&s);
                }
            } else if (!now_present && card_present) {
                card_present = 0;
                write_removed(1, reader_name);
            }

            state.dwCurrentState = state.dwEventState;
        }
        /* Reader unplugged or otherwise lost: go back and rediscover it. */
    }

    SCardReleaseContext(hContext);  /* unreachable: the loop above runs forever */
    return 0;
}