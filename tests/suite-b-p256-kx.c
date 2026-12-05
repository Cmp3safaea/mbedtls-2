/*
 * Handshake tests for the published NSA Suite B configuration
 * (configs/config-suite-b.h and configs/crypto-config-suite-b.h).
 *
 * A Suite B endpoint must negotiate ECDHE on secp384r1 with
 * TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384, and must refuse a peer
 * that offers only secp256r1 or only the AES-128-GCM suite.
 *
 * These checks fail while that configuration still compiles in
 * secp256r1 and still offers AES-128-GCM.
 *
 * Not exercised here: mbedtls_x509_crt_profile_suiteb still accepts
 * P-256 certificates, and the Suite B signature-algorithm presets
 * still advertise ecdsa_secp256r1_sha256. Those affect authentication,
 * not the ECDHE group this test drives.
 */

#include "mbedtls/build_info.h"

#include "mbedtls/pk.h"
#include "mbedtls/platform.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RFC 8422 ECCurveType.named_curve. The library writes this value
 * at the start of ServerECDHParams. */
#define TLS_EC_CURVE_TYPE_NAMED_CURVE 3

#define TLS_HS_CLIENT_HELLO 1
#define TLS_HS_SERVER_KEY_EXCHANGE 12
#define TLS_RECORD_HANDSHAKE 22
#define TLS_EXT_SUPPORTED_GROUPS 0x000a

#define PIPE_CAP (64 * 1024)

static const char *REQUIRED_CIPHERSUITE =
    "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384";

static const uint16_t p384_then_p256[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};

static const uint16_t only_p256[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};

static const int only_aes128[] = {
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    0
};

typedef struct {
    unsigned char data[PIPE_CAP];
    size_t len;
    size_t rd;
} pipe_t;

typedef struct {
    pipe_t c2s;
    pipe_t s2c;
    pipe_t c2s_all;
    pipe_t s2c_all;
} link_t;

static int g_failed;

static void fail(const char *name, const char *detail)
{
    fprintf(stderr, "FAIL %s: %s\n", name, detail);
    g_failed = 1;
}

static void pass(const char *name)
{
    printf("PASS %s\n", name);
}

static int pipe_send(pipe_t *dst, pipe_t *copy,
                     const unsigned char *buf, size_t len)
{
    if (len > PIPE_CAP - dst->len || len > PIPE_CAP - copy->len) {
        return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    }
    memcpy(dst->data + dst->len, buf, len);
    dst->len += len;
    memcpy(copy->data + copy->len, buf, len);
    copy->len += len;
    return (int) len;
}

static int pipe_recv(pipe_t *src, unsigned char *buf, size_t len)
{
    size_t avail = src->len - src->rd;

    if (avail == 0) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (len > avail) {
        len = avail;
    }
    memcpy(buf, src->data + src->rd, len);
    src->rd += len;
    return (int) len;
}

static int client_send(void *ctx, const unsigned char *buf, size_t len)
{
    link_t *link = ctx;
    return pipe_send(&link->c2s, &link->c2s_all, buf, len);
}

static int client_recv(void *ctx, unsigned char *buf, size_t len)
{
    link_t *link = ctx;
    return pipe_recv(&link->s2c, buf, len);
}

static int server_send(void *ctx, const unsigned char *buf, size_t len)
{
    link_t *link = ctx;
    return pipe_send(&link->s2c, &link->s2c_all, buf, len);
}

static int server_recv(void *ctx, unsigned char *buf, size_t len)
{
    link_t *link = ctx;
    return pipe_recv(&link->c2s, buf, len);
}

static size_t link_written(const link_t *link)
{
    return link->c2s_all.len + link->s2c_all.len;
}

static int read_file(const char *path, unsigned char **out, size_t *out_len)
{
    FILE *fp;
    long sz;
    unsigned char *buf;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = calloc((size_t) sz + 1, 1);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }
    if (fread(buf, 1, (size_t) sz, fp) != (size_t) sz) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    buf[sz] = 0;
    *out = buf;
    *out_len = (size_t) sz + 1;
    return 0;
}

/*
 * Walk handshake messages inside one direction of the transcript.
 * Returns 0 and sets *body / *body_len when hs_type is found.
 */
static int find_handshake(const unsigned char *buf, size_t len,
                          unsigned char hs_type,
                          const unsigned char **body, size_t *body_len)
{
    size_t off = 0;

    while (off + 5 <= len) {
        unsigned rec_type = buf[off];
        size_t rec_len = ((size_t) buf[off + 3] << 8) | buf[off + 4];
        const unsigned char *rec;
        const unsigned char *end;

        if (rec_len > len - (off + 5)) {
            return -1;
        }
        rec = buf + off + 5;
        end = rec + rec_len;
        off += 5 + rec_len;

        if (rec_type != TLS_RECORD_HANDSHAKE) {
            continue;
        }
        while (rec + 4 <= end) {
            unsigned type = rec[0];
            size_t hs_len = ((size_t) rec[1] << 16) |
                            ((size_t) rec[2] << 8) |
                            rec[3];
            if (hs_len > (size_t) (end - (rec + 4))) {
                return -1;
            }
            if (type == hs_type) {
                *body = rec + 4;
                *body_len = hs_len;
                return 0;
            }
            rec += 4 + hs_len;
        }
    }
    return -1;
}

static int client_hello_groups(const link_t *link,
                               uint16_t *groups, size_t max, size_t *count)
{
    const unsigned char *body;
    size_t body_len;
    size_t pos;
    size_t session_len;
    size_t cs_len;
    size_t comp_len;
    size_t ext_len;
    size_t ext_end;

    *count = 0;
    if (find_handshake(link->c2s_all.data, link->c2s_all.len,
                       TLS_HS_CLIENT_HELLO, &body, &body_len) != 0) {
        return -1;
    }
    /* version(2) + random(32) */
    if (body_len < 35) {
        return -1;
    }
    pos = 34;
    session_len = body[pos];
    pos += 1;
    if (session_len > body_len - pos) {
        return -1;
    }
    pos += session_len;
    if (pos + 2 > body_len) {
        return -1;
    }
    cs_len = ((size_t) body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (cs_len > body_len - pos) {
        return -1;
    }
    pos += cs_len;
    if (pos + 1 > body_len) {
        return -1;
    }
    comp_len = body[pos];
    pos += 1;
    if (comp_len > body_len - pos) {
        return -1;
    }
    pos += comp_len;
    if (pos == body_len) {
        return -1;
    }
    if (pos + 2 > body_len) {
        return -1;
    }
    ext_len = ((size_t) body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (ext_len != body_len - pos) {
        return -1;
    }
    ext_end = pos + ext_len;
    while (pos + 4 <= ext_end) {
        unsigned ext_type = ((unsigned) body[pos] << 8) | body[pos + 1];
        size_t this_len = ((size_t) body[pos + 2] << 8) | body[pos + 3];
        pos += 4;
        if (this_len > ext_end - pos) {
            return -1;
        }
        if (ext_type == TLS_EXT_SUPPORTED_GROUPS && this_len >= 2) {
            size_t list_len = ((size_t) body[pos] << 8) | body[pos + 1];
            size_t i;
            if (list_len + 2 != this_len || (list_len % 2) != 0) {
                return -1;
            }
            for (i = 0; i < list_len; i += 2) {
                if (*count >= max) {
                    return -1;
                }
                groups[*count] = (uint16_t) ((((unsigned) body[pos + 2 + i]) << 8) |
                                             body[pos + 3 + i]);
                (*count)++;
            }
            return 0;
        }
        pos += this_len;
    }
    return -1;
}

static int server_key_exchange_group(const link_t *link, uint16_t *group,
                                    unsigned *point_len)
{
    const unsigned char *body;
    size_t body_len;

    if (find_handshake(link->s2c_all.data, link->s2c_all.len,
                       TLS_HS_SERVER_KEY_EXCHANGE, &body, &body_len) != 0) {
        return -1;
    }
    if (body_len < 4 || body[0] != TLS_EC_CURVE_TYPE_NAMED_CURVE) {
        return -1;
    }
    *group = (uint16_t) ((((unsigned) body[1]) << 8) | body[2]);
    *point_len = body[3];
    if ((size_t) *point_len + 4 > body_len) {
        return -1;
    }
    return 0;
}

static int point_len_matches(uint16_t group, unsigned point_len)
{
    if (group == MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1) {
        return point_len == 65;
    }
    if (group == MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1) {
        return point_len == 97;
    }
    return 0;
}

static int drive_handshake(mbedtls_ssl_context *client,
                           mbedtls_ssl_context *server,
                           link_t *link)
{
    int client_done = 0;
    int server_done = 0;
    size_t prev = 0;
    int stalls = 0;
    int i;

    for (i = 0; i < 80 && (!client_done || !server_done); i++) {
        size_t now;

        if (!server_done) {
            int ret = mbedtls_ssl_handshake(server);
            if (ret == 0) {
                server_done = 1;
            } else if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
                       ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                return ret;
            }
        }
        if (!client_done) {
            int ret = mbedtls_ssl_handshake(client);
            if (ret == 0) {
                client_done = 1;
            } else if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
                       ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                return ret;
            }
        }
        now = link_written(link);
        if (now == prev) {
            if (++stalls > 4) {
                return MBEDTLS_ERR_SSL_WANT_READ;
            }
        } else {
            stalls = 0;
            prev = now;
        }
    }
    if (!client_done || !server_done) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return 0;
}

static int exchange(mbedtls_ssl_context *writer, mbedtls_ssl_context *reader,
                    link_t *link, const unsigned char *msg, size_t msg_len)
{
    unsigned char got[32];
    size_t filled = 0;
    int wrote = 0;
    size_t prev = link_written(link);
    int stalls = 0;
    int i;

    if (msg_len > sizeof(got)) {
        return -1;
    }
    for (i = 0; i < 40 && (!wrote || filled < msg_len); i++) {
        size_t now;

        if (!wrote) {
            int ret = mbedtls_ssl_write(writer, msg, msg_len);
            if (ret == (int) msg_len) {
                wrote = 1;
            } else if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
                       ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                return ret;
            }
        }
        if (filled < msg_len) {
            int ret = mbedtls_ssl_read(reader, got + filled, msg_len - filled);
            if (ret > 0) {
                filled += (size_t) ret;
            } else if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
                       ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                return ret;
            }
        }
        now = link_written(link);
        if (now == prev) {
            if (++stalls > 4) {
                return -1;
            }
        } else {
            stalls = 0;
            prev = now;
        }
    }
    if (!wrote || filled != msg_len || memcmp(got, msg, msg_len) != 0) {
        return -1;
    }
    return 0;
}

struct endpoint {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
};

static int setup_endpoint(struct endpoint *ep, int role, int preset,
                          mbedtls_x509_crt *cert, mbedtls_pk_context *key,
                          link_t *link)
{
    int ret;

    mbedtls_ssl_init(&ep->ssl);
    mbedtls_ssl_config_init(&ep->conf);
    ret = mbedtls_ssl_config_defaults(&ep->conf, role,
                                      MBEDTLS_SSL_TRANSPORT_STREAM, preset);
    if (ret != 0) {
        return ret;
    }
    if (role == MBEDTLS_SSL_IS_CLIENT) {
        mbedtls_ssl_conf_authmode(&ep->conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        ret = mbedtls_ssl_conf_own_cert(&ep->conf, cert, key);
        if (ret != 0) {
            return ret;
        }
    }
    ret = mbedtls_ssl_setup(&ep->ssl, &ep->conf);
    if (ret != 0) {
        return ret;
    }
    if (role == MBEDTLS_SSL_IS_CLIENT) {
        ret = mbedtls_ssl_set_hostname(&ep->ssl, "localhost");
        if (ret != 0) {
            return ret;
        }
        mbedtls_ssl_set_bio(&ep->ssl, link, client_send, client_recv, NULL);
    } else {
        mbedtls_ssl_set_bio(&ep->ssl, link, server_send, server_recv, NULL);
    }
    return 0;
}

static void free_endpoint(struct endpoint *ep)
{
    mbedtls_ssl_free(&ep->ssl);
    mbedtls_ssl_config_free(&ep->conf);
}

static const char *preset_name(int preset)
{
    return preset == MBEDTLS_SSL_PRESET_SUITEB ? "suiteb-preset" : "default-preset";
}

/* Both ends keep the preset group list and ciphersuite list. */
static void test_negotiates_p384(const char *name, int preset,
                                 mbedtls_x509_crt *cert, mbedtls_pk_context *key)
{
    struct endpoint client, server;
    link_t link;
    uint16_t group = 0;
    unsigned point_len = 0;
    uint16_t offered[8];
    size_t offered_count = 0;
    size_t i;
    int saw_p256 = 0;
    int saw_p384 = 0;
    const char *suite;
    const unsigned char msg[] = "ping";
    int ret;
    char detail[160];

    memset(&link, 0, sizeof(link));
    memset(&client, 0, sizeof(client));
    memset(&server, 0, sizeof(server));

    ret = setup_endpoint(&client, MBEDTLS_SSL_IS_CLIENT, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "client setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }
    ret = setup_endpoint(&server, MBEDTLS_SSL_IS_SERVER, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "server setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }

    ret = drive_handshake(&client.ssl, &server.ssl, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail),
                 "handshake returned -0x%x (preset %s)",
                 -ret, preset_name(preset));
        fail(name, detail);
        goto cleanup;
    }

    if (client_hello_groups(&link, offered, 8, &offered_count) != 0) {
        fail(name, "ClientHello supported_groups extension was not parsed");
        goto cleanup;
    }
    for (i = 0; i < offered_count; i++) {
        if (offered[i] == MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1) {
            saw_p256 = 1;
        }
        if (offered[i] == MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1) {
            saw_p384 = 1;
        }
    }
    if (saw_p256 || !saw_p384) {
        uint16_t negotiated = 0;
        unsigned negotiated_len = 0;
        const char *negotiated_suite = mbedtls_ssl_get_ciphersuite(&server.ssl);
        if (server_key_exchange_group(&link, &negotiated, &negotiated_len) != 0) {
            negotiated = 0;
        }
        snprintf(detail, sizeof(detail),
                 "ClientHello secp256r1=%d secp384r1=%d count=%zu; "
                 "ServerKeyExchange group 0x%04x point_len %u; ciphersuite %s",
                 saw_p256, saw_p384, offered_count,
                 negotiated, negotiated_len,
                 negotiated_suite == NULL ? "(null)" : negotiated_suite);
        fail(name, detail);
        goto cleanup;
    }

    if (server_key_exchange_group(&link, &group, &point_len) != 0) {
        fail(name, "ServerKeyExchange named group was not parsed");
        goto cleanup;
    }
    if (group != MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 ||
        !point_len_matches(group, point_len)) {
        snprintf(detail, sizeof(detail),
                 "ServerKeyExchange named group 0x%04x point_len %u",
                 group, point_len);
        fail(name, detail);
        goto cleanup;
    }

    suite = mbedtls_ssl_get_ciphersuite(&client.ssl);
    if (suite == NULL || strcmp(suite, REQUIRED_CIPHERSUITE) != 0) {
        snprintf(detail, sizeof(detail), "negotiated ciphersuite %s",
                 suite == NULL ? "(null)" : suite);
        fail(name, detail);
        goto cleanup;
    }
    if (strcmp(mbedtls_ssl_get_ciphersuite(&server.ssl), REQUIRED_CIPHERSUITE) != 0) {
        fail(name, "server ciphersuite does not match the client");
        goto cleanup;
    }

    ret = exchange(&client.ssl, &server.ssl, &link, msg, sizeof(msg) - 1);
    if (ret != 0) {
        snprintf(detail, sizeof(detail),
                 "application data protected by the negotiated keys returned -0x%x",
                 ret < 0 ? -ret : ret);
        fail(name, detail);
        goto cleanup;
    }

    printf("PASS %s (group secp384r1, %s, application data ok)\n",
           name, suite);

cleanup:
    free_endpoint(&client);
    free_endpoint(&server);
}

/*
 * Client prefers secp384r1 but also offers secp256r1. The server's
 * preset order must not select secp256r1.
 */
static void test_server_does_not_prefer_p256(const char *name, int preset,
                                            mbedtls_x509_crt *cert,
                                            mbedtls_pk_context *key)
{
    struct endpoint client, server;
    link_t link;
    uint16_t group = 0;
    unsigned point_len = 0;
    int ret;
    char detail[160];

    memset(&link, 0, sizeof(link));
    memset(&client, 0, sizeof(client));
    memset(&server, 0, sizeof(server));

    ret = setup_endpoint(&client, MBEDTLS_SSL_IS_CLIENT, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "client setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }
    mbedtls_ssl_conf_groups(&client.conf, p384_then_p256);

    ret = setup_endpoint(&server, MBEDTLS_SSL_IS_SERVER, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "server setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }

    ret = drive_handshake(&client.ssl, &server.ssl, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "handshake returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }
    if (server_key_exchange_group(&link, &group, &point_len) != 0 ||
        group != MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 ||
        !point_len_matches(group, point_len)) {
        snprintf(detail, sizeof(detail),
                 "server selected named group 0x%04x point_len %u",
                 group, point_len);
        fail(name, detail);
        goto cleanup;
    }
    pass(name);

cleanup:
    free_endpoint(&client);
    free_endpoint(&server);
}

/* A peer that offers only secp256r1 must not complete ECDHE. */
static void test_rejects_p256_only(const char *name, int preset,
                                  mbedtls_x509_crt *cert, mbedtls_pk_context *key)
{
    struct endpoint client, server;
    link_t link;
    uint16_t group = 0;
    unsigned point_len = 0;
    int ret;
    char detail[160];

    memset(&link, 0, sizeof(link));
    memset(&client, 0, sizeof(client));
    memset(&server, 0, sizeof(server));

    ret = setup_endpoint(&client, MBEDTLS_SSL_IS_CLIENT, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "client setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }
    mbedtls_ssl_conf_groups(&client.conf, only_p256);

    ret = setup_endpoint(&server, MBEDTLS_SSL_IS_SERVER, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "server setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }

    ret = drive_handshake(&client.ssl, &server.ssl, &link);
    if (ret == 0) {
        if (server_key_exchange_group(&link, &group, &point_len) == 0) {
            snprintf(detail, sizeof(detail),
                     "handshake completed on named group 0x%04x", group);
        } else {
            snprintf(detail, sizeof(detail),
                     "handshake completed for a secp256r1-only client");
        }
        fail(name, detail);
        goto cleanup;
    }
    if (server_key_exchange_group(&link, &group, &point_len) == 0 &&
        group == MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1) {
        fail(name, "ServerKeyExchange selected secp256r1 before the handshake failed");
        goto cleanup;
    }
    printf("PASS %s (handshake refused, -0x%x)\n", name, -ret);

cleanup:
    free_endpoint(&client);
    free_endpoint(&server);
}

/* A peer that offers only AES-128-GCM must not complete the handshake. */
static void test_rejects_aes128(const char *name, int preset,
                               mbedtls_x509_crt *cert, mbedtls_pk_context *key)
{
    struct endpoint client, server;
    link_t link;
    int ret;
    char detail[160];
    const char *suite;

    memset(&link, 0, sizeof(link));
    memset(&client, 0, sizeof(client));
    memset(&server, 0, sizeof(server));

    ret = setup_endpoint(&client, MBEDTLS_SSL_IS_CLIENT, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "client setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }
    mbedtls_ssl_conf_ciphersuites(&client.conf, only_aes128);

    ret = setup_endpoint(&server, MBEDTLS_SSL_IS_SERVER, preset, cert, key, &link);
    if (ret != 0) {
        snprintf(detail, sizeof(detail), "server setup returned -0x%x", -ret);
        fail(name, detail);
        goto cleanup;
    }

    ret = drive_handshake(&client.ssl, &server.ssl, &link);
    if (ret == 0) {
        suite = mbedtls_ssl_get_ciphersuite(&server.ssl);
        snprintf(detail, sizeof(detail),
                 "handshake completed with %s",
                 suite == NULL ? "(null)" : suite);
        fail(name, detail);
        goto cleanup;
    }
    printf("PASS %s (handshake refused, -0x%x)\n", name, -ret);

cleanup:
    free_endpoint(&client);
    free_endpoint(&server);
}

static void test_supported_group_list(void)
{
    const uint16_t *groups = mbedtls_ssl_get_supported_group_list();
    int saw_p256 = 0;
    int saw_p384 = 0;
    const uint16_t *cursor;
    char listed[128];
    size_t used = 0;

    listed[0] = 0;
    if (groups == NULL) {
        fail("test_supported_group_list_excludes_p256", "group list is null");
        return;
    }
    for (cursor = groups; *cursor != MBEDTLS_SSL_IANA_TLS_GROUP_NONE; cursor++) {
        int n;
        if (*cursor == MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1) {
            saw_p256 = 1;
        }
        if (*cursor == MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1) {
            saw_p384 = 1;
        }
        n = snprintf(listed + used, sizeof(listed) - used, "%s0x%04x",
                     used == 0 ? "" : ",", *cursor);
        if (n < 0 || (size_t) n >= sizeof(listed) - used) {
            break;
        }
        used += (size_t) n;
    }
    if (saw_p256 || !saw_p384) {
        char detail[180];
        snprintf(detail, sizeof(detail),
                 "default group list is [%s] (secp256r1=%d secp384r1=%d)",
                 listed, saw_p256, saw_p384);
        fail("test_supported_group_list_excludes_p256", detail);
        return;
    }
    pass("test_supported_group_list_excludes_p256");
}

int main(int argc, char **argv)
{
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    unsigned char *cert_pem = NULL;
    unsigned char *key_pem = NULL;
    size_t cert_len = 0;
    size_t key_len = 0;
    psa_status_t status;
    int ret;

    if (argc != 3) {
        fprintf(stderr, "usage: %s <cert.pem> <key.pem>\n", argv[0]);
        return 2;
    }

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        fprintf(stderr, "psa_crypto_init failed: %d\n", (int) status);
        return 1;
    }

    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    if (read_file(argv[1], &cert_pem, &cert_len) != 0 ||
        read_file(argv[2], &key_pem, &key_len) != 0) {
        fprintf(stderr, "failed to read certificate or key\n");
        return 1;
    }
    ret = mbedtls_x509_crt_parse(&cert, cert_pem, cert_len);
    if (ret != 0) {
        fprintf(stderr, "mbedtls_x509_crt_parse returned -0x%x\n", -ret);
        return 1;
    }
    ret = mbedtls_pk_parse_key(&key, key_pem, key_len, NULL, 0);
    if (ret != 0) {
        fprintf(stderr, "mbedtls_pk_parse_key returned -0x%x\n", -ret);
        return 1;
    }

    test_supported_group_list();

    test_negotiates_p384("test_default_preset_negotiates_p384_aes256",
                         MBEDTLS_SSL_PRESET_DEFAULT, &cert, &key);
    test_negotiates_p384("test_suiteb_preset_negotiates_p384_aes256",
                         MBEDTLS_SSL_PRESET_SUITEB, &cert, &key);

    test_server_does_not_prefer_p256(
        "test_default_preset_ignores_client_p256_offer",
        MBEDTLS_SSL_PRESET_DEFAULT, &cert, &key);
    test_server_does_not_prefer_p256(
        "test_suiteb_preset_ignores_client_p256_offer",
        MBEDTLS_SSL_PRESET_SUITEB, &cert, &key);

    test_rejects_p256_only("test_default_preset_rejects_p256_only_client",
                           MBEDTLS_SSL_PRESET_DEFAULT, &cert, &key);
    test_rejects_p256_only("test_suiteb_preset_rejects_p256_only_client",
                           MBEDTLS_SSL_PRESET_SUITEB, &cert, &key);

    test_rejects_aes128("test_default_preset_rejects_aes128_only_client",
                        MBEDTLS_SSL_PRESET_DEFAULT, &cert, &key);
    test_rejects_aes128("test_suiteb_preset_rejects_aes128_only_client",
                        MBEDTLS_SSL_PRESET_SUITEB, &cert, &key);

    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&cert);
    free(cert_pem);
    free(key_pem);
    mbedtls_psa_crypto_free();

    if (g_failed) {
        fprintf(stderr, "Suite B P-256 key-exchange tests failed\n");
        return 1;
    }
    printf("All Suite B key-exchange tests passed\n");
    return 0;
}
