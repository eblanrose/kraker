#include "kraker_tls.h"
#include "asn1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/socket.h>

/* ------------------------------------------------------------------------- */

static struct {
    int ready;
    uint8_t *cert_der;
    size_t cert_len;
    assl_rsa_key key;
} tls;


static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = 0;
    *out_len = rd;
    return buf;
}

static const uint8_t *find_bytes(const uint8_t *hay, size_t hay_len,
                                 const char *needle, size_t needle_len) {
    if (needle_len == 0 || hay_len < needle_len) return NULL;
    for (size_t i = 0; i + needle_len <= hay_len; i++)
        if (memcmp(hay + i, needle, needle_len) == 0) return hay + i;
    return NULL;
}

static int b64_value(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static uint8_t *b64_decode(const uint8_t *in, size_t in_len, size_t *out_len) {
    uint8_t *out = malloc(in_len / 4 * 3 + 4);
    if (!out) return NULL;
    size_t o = 0;
    int quad[4];
    int qn = 0;
    int pad = 0;
    for (size_t i = 0; i < in_len; i++) {
        int c = in[i];
        if (isspace(c)) continue;
        if (c == '=') { pad++; quad[qn++] = 0; }
        else {
            int v = b64_value(c);
            if (v < 0) continue;
            quad[qn++] = v;
        }
        if (qn == 4) {
            out[o++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
            if (pad < 2) out[o++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
            if (pad < 1) out[o++] = (uint8_t)((quad[2] << 6) | quad[3]);
            qn = 0;
            pad = 0;
        }
    }
    out[o] = 0;
    *out_len = o;
    return out;
}

static uint8_t *pem_decode_block(const uint8_t *data, size_t len, size_t *out_len) {
    static const char begin[] = "-----BEGIN ";
    static const char end[] = "-----END ";
    const uint8_t *endp = data + len;

    const uint8_t *b = find_bytes(data, len, begin, sizeof(begin) - 1);
    if (!b) return NULL;
    b += sizeof(begin) - 1;

    const uint8_t *body = NULL;
    for (const uint8_t *s = b; s + 2 <= endp; s++) {
        if (s[0] == '-' && s[1] == '-') {
            const uint8_t *nl = (const uint8_t *)memchr(s, '\n', (size_t)(endp - s));
            if (nl) { body = nl + 1; break; }
        }
    }
    if (!body) return NULL;

    const uint8_t *e = find_bytes(body, (size_t)(endp - body), end, sizeof(end) - 1);
    if (!e) return NULL;

    return b64_decode(body, (size_t)(e - body), out_len);
}


static int bn_from_node(assl_bn *out, const asn1_node *n) {
    uint8_t buf[520];
    int l = asn1_read_int(n, buf, sizeof buf);
    if (l <= 0) return -1;
    return assl_bn_from_bin(out, buf, (size_t)l);
}

static int parse_pkcs1(const uint8_t *der, size_t len, assl_rsa_key *k) {
    asn1_node seq;
    if (asn1_parse(der, len, &seq) < 0 || seq.tag != ASN1_TAG_SEQUENCE)
        return -1;

    asn1_node v[9];
    const uint8_t *p = seq.value;
    const uint8_t *end = seq.value + seq.len;
    size_t n = 0;
    while (p < end) {
        if (n >= 9) return -1;
        if (asn1_parse(p, (size_t)(end - p), &v[n]) < 0) return -1;
        if (v[n].tag != ASN1_TAG_INTEGER) return -1;
        p = v[n].end;
        n++;
    }
    if (n < 9) return -1;

    assl_rsa_init(k);
    assl_bn bn[8];
    for (int i = 0; i < 8; i++) assl_bn_init(&bn[i]);
    int ok = 1;
    for (int i = 0; i < 8 && ok; i++)
        if (bn_from_node(&bn[i], &v[i + 1]) != 0) ok = 0;
    if (ok)
        ok = assl_rsa_set_key(k, &bn[0], &bn[1], &bn[2], &bn[3],
                              &bn[4], &bn[5], &bn[6], &bn[7]) == 0;
    for (int i = 0; i < 8; i++) assl_bn_free(&bn[i]);
    return ok ? 0 : -1;
}

static int parse_pkcs8(const uint8_t *der, size_t len, assl_rsa_key *k) {
    asn1_node seq;
    if (asn1_parse(der, len, &seq) < 0 || seq.tag != ASN1_TAG_SEQUENCE)
        return -1;
    asn1_node oct;
    if (asn1_find(&seq, ASN1_TAG_OCTET_STRING, &oct) < 0) return -1;
    return parse_pkcs1(oct.value, oct.len, k);
}

static int parse_private_key_der(const uint8_t *der, size_t len, assl_rsa_key *k) {
    if (parse_pkcs1(der, len, k) == 0) return 0;
    return parse_pkcs8(der, len, k);
}

static uint8_t *load_der_file(const char *path, size_t *out_len) {
    size_t raw_len = 0;
    uint8_t *raw = read_file(path, &raw_len);
    if (!raw) return NULL;

    uint8_t *der = NULL;
    size_t der_len = 0;
    if (find_bytes(raw, raw_len, "-----BEGIN", 10)) {
        der = pem_decode_block(raw, raw_len, &der_len);
        free(raw);
    } else {
        der = raw;
        der_len = raw_len;
    }
    if (!der || der_len == 0) { free(der); return NULL; }
    *out_len = der_len;
    return der;
}


int kraker_tls_load(const char *cert_path, const char *key_path) {
    if (tls.ready || !cert_path || !key_path) return -1;

    size_t cert_len = 0, key_len = 0;
    uint8_t *cert_der = load_der_file(cert_path, &cert_len);
    if (!cert_der) {
        fprintf(stderr, "kraker tls: cannot read certificate '%s'\n", cert_path);
        return -1;
    }
    uint8_t *key_der = load_der_file(key_path, &key_len);
    if (!key_der) {
        fprintf(stderr, "kraker tls: cannot read private key '%s'\n", key_path);
        free(cert_der);
        return -1;
    }

    assl_rsa_key key;
    if (parse_private_key_der(key_der, key_len, &key) != 0) {
        fprintf(stderr, "kraker tls: unsupported private key '%s' "
                        "(need RSA PKCS#1 or PKCS#8)\n", key_path);
        free(cert_der);
        free(key_der);
        return -1;
    }
    free(key_der);

    tls.cert_der = cert_der;
    tls.cert_len = cert_len;
    tls.key = key;
    tls.ready = 1;

    fprintf(stderr, "kraker tls: loaded certificate (%zu bytes DER) and RSA key\n",
            cert_len);
    return 0;
}

void kraker_tls_unload(void) {
    if (!tls.ready) return;
    free(tls.cert_der);
    tls.cert_der = NULL;
    tls.cert_len = 0;
    assl_rsa_free(&tls.key);
    tls.ready = 0;
}

int kraker_tls_ready(void) {
    return tls.ready;
}


#define KRAKER_PEEK_MAX 4096

static uint16_t peek_client_version(int fd) {
    uint8_t buf[KRAKER_PEEK_MAX];
    ssize_t n = recv(fd, buf, sizeof buf, MSG_PEEK);
    if (n < 9) return TLS13_VERSION;

    if (buf[0] != SSL3_CT_HANDSHAKE) return TLS13_VERSION;
    size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
    if (rec_len + 5 > (size_t)n) return TLS13_VERSION;

    if (buf[5] != SSL3_HS_CLIENT_HELLO) return TLS13_VERSION;
    size_t hs_len = ((size_t)buf[6] << 16) | ((size_t)buf[7] << 8) | buf[8];
    const uint8_t *p = buf + 9;
    const uint8_t *end = p + hs_len;
    if (end > buf + n) return TLS13_VERSION;

    if (p + 2 + 32 + 1 > end) return TLS13_VERSION;
    uint16_t legacy = ((uint16_t)p[0] << 8) | p[1];
    p += 2 + 32;

    uint8_t sid_len = *p++;
    if (p + sid_len + 2 > end) return TLS13_VERSION;
    p += sid_len;

    uint16_t cs_len = ((uint16_t)p[0] << 8) | p[1];
    p += 2;
    if (p + cs_len + 1 > end) return TLS13_VERSION;
    p += cs_len;

    uint8_t comp_len = *p++;
    if (p + comp_len + 2 > end) return TLS13_VERSION;
    p += comp_len;

    uint16_t ext_len = ((uint16_t)p[0] << 8) | p[1];
    p += 2;
    const uint8_t *ext_end = p + ext_len;
    if (ext_end > end) ext_end = end;

    while (p + 4 <= ext_end) {
        uint16_t et = ((uint16_t)p[0] << 8) | p[1];
        uint16_t el = ((uint16_t)p[2] << 8) | p[3];
        p += 4;
        if (p + el > ext_end) break;
        if (et == SSL3_EXT_SUPPORTED_VERSIONS && el >= 1) {
            uint8_t vlen = p[0];
            for (size_t i = 1; i + 1 < (size_t)vlen + 1 && i + 1 < el; i += 2) {
                uint16_t v = ((uint16_t)p[i] << 8) | p[i + 1];
                if (v == TLS13_VERSION) return TLS13_VERSION;
            }
            return TLS12_VERSION;
        }
        p += el;
    }

    return legacy >= TLS12_VERSION ? TLS12_VERSION : TLS12_VERSION;
}


int kraker_tls_accept(int fd, assl_ssl **out) {
    if (!tls.ready || !out) return -1;

    assl_ssl *ssl = malloc(sizeof *ssl);
    if (!ssl) return -1;

    static const uint8_t alpn[] = {
        0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };

    uint16_t version = peek_client_version(fd);

    assl_ssl_init(ssl, 0);
    assl_ssl_set_version(ssl, version);
    assl_ssl_set_verify(ssl, 0, NULL);
    assl_ssl_set_cert(ssl, tls.cert_der, tls.cert_len, &tls.key);
    assl_ssl_set_alpn(ssl, alpn, sizeof alpn);

    if (assl_ssl_handshake(ssl, fd, fd) < 0) {
        free(ssl);
        return -1;
    }
    *out = ssl;
    return 0;
}

int kraker_tls_recv(assl_ssl *ssl, int fd, void *buf, size_t len) {
    return assl_ssl_read(ssl, fd, buf, len);
}

int kraker_tls_send(assl_ssl *ssl, int fd, const void *buf, size_t len) {
    return assl_ssl_write(ssl, fd, buf, len);
}

void kraker_tls_close(assl_ssl *ssl, int fd) {
    if (!ssl) return;
    assl_ssl_shutdown(ssl, fd);
    assl_ssl_free(ssl);
    free(ssl);
}
