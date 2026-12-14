#include "CLDAPShim.h"
#include <sys/time.h>
#include <ldap.h>
#include <sasl/sasl.h>
#include <stdlib.h>
#include <string.h>

// macOS 将 LDAP.framework 标为弃用；仅此翻译单元使用其 C API。
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

// 第一个属性仅用于 RootDSE，其余仅用于单用户查询。
static char *attributes[] = {
    "defaultNamingContext", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed",
    "userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime", "memberOf", NULL
};
enum { attribute_count = sizeof(attributes) / sizeof(attributes[0]) - 1 };

struct KBLDAPSession {
    LDAP *ld;
    struct timeval timeout;
    bool bound;
    struct berval **values[attribute_count];
    size_t counts[attribute_count];
};

bool kb_ldap_available(void) {
    return ldap_err2string(LDAP_SUCCESS) != NULL;
}

const char *kb_ldap_error_string(int code) {
    return ldap_err2string(code);
}

static void clear_values(KBLDAPSession *session) {
    for (int i = 0; i < attribute_count; ++i) {
        if (session->values[i]) ldap_value_free_len(session->values[i]);
        session->values[i] = NULL;
        session->counts[i] = 0;
    }
}

void kb_ldap_close(KBLDAPSession *session) {
    if (!session) return;
    clear_values(session);
    if (session->ld) ldap_unbind_ext_s(session->ld, NULL, NULL);
    free(session);
}

// ldap_initialize 支持 URI 列表。只准单个 DNS 主机或 IPv4，拒绝转义、路径和附加 URI。
static bool valid_endpoint(const char *uri) {
    const char prefix[] = "ldaps://";
    if (!uri || strncmp(uri, prefix, sizeof(prefix) - 1)) return false;
    const char *host = uri + sizeof(prefix) - 1;
    size_t n = strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.");
    if (!n || n > 253) return false;
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i != n && host[i] != '.') continue;
        if (i == start || i - start > 63 || host[start] == '-' || host[i - 1] == '-') return false;
        start = i + 1;
    }
    if (!host[n]) return true;
    if (host[n] != ':') return false;
    const char *port = host + n + 1;
    size_t digits = strspn(port, "0123456789");
    if (!digits || digits > 5 || port[digits]) return false;
    long number = strtol(port, NULL, 10);
    return number > 0 && number <= 65535 && number != LDAP_PORT;
}

int kb_ldap_open(const char *uri, int timeout_ms, KBLDAPSession **out) {
    if (!out) return LDAP_PARAM_ERROR;
    *out = NULL;
    if (!valid_endpoint(uri) || timeout_ms <= 0 || timeout_ms > 5000) return LDAP_PARAM_ERROR;
    KBLDAPSession *session = calloc(1, sizeof(*session));
    if (!session) return LDAP_NO_MEMORY;
    int rc = ldap_initialize(&session->ld, uri);
    if (rc != LDAP_SUCCESS) {
        kb_ldap_close(session);
        return rc;
    }
    LDAP *ld = session->ld;
    int version = LDAP_VERSION3, require = LDAP_OPT_X_TLS_DEMAND, client = 0;
    session->timeout = (struct timeval){timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    if (ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &session->timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_TIMEOUT, &session->timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_X_SASL_NOCANON, LDAP_OPT_ON) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &require) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_X_TLS_NEWCTX, &client) != LDAP_OPT_SUCCESS) {
        kb_ldap_close(session);
        return LDAP_LOCAL_ERROR;
    }
    *out = session;
    return LDAP_SUCCESS;
}

// 只用系统票据缓存；不允许 SASL 回调交互索取凭据。
static int use_ticket(LDAP *ld, unsigned flags, void *defaults, void *interactions) {
    (void)ld;
    (void)flags;
    (void)defaults;
    if (!interactions) return LDAP_PARAM_ERROR;
    for (sasl_interact_t *item = interactions; item->id != SASL_CB_LIST_END; ++item) {
        switch (item->id) {
            case SASL_CB_USER:
            case SASL_CB_AUTHNAME:
            case SASL_CB_GETREALM:
                item->result = item->defresult ? item->defresult : "";
                item->len = (unsigned)strlen(item->result);
                break;
            default: return LDAP_AUTH_UNKNOWN;
        }
    }
    return LDAP_SUCCESS;
}

int kb_ldap_bind_gssapi(KBLDAPSession *session) {
    if (!session) return LDAP_PARAM_ERROR;
    clear_values(session);
    int rc = ldap_sasl_interactive_bind_s(session->ld, NULL, "GSSAPI", NULL, NULL,
                                          LDAP_SASL_QUIET, use_ticket, NULL);
    session->bound = rc == LDAP_SUCCESS;
    return rc;
}

static int search(KBLDAPSession *session, const char *base, const char *filter, bool root) {
    if (!session || !session->bound) return LDAP_PARAM_ERROR;
    clear_values(session);
    if (!base || (!root && !*base) || !filter || !*filter) return LDAP_PARAM_ERROR;
    char *root_attrs[] = {attributes[0], NULL};
    LDAPMessage *result = NULL;
    LDAP *ld = session->ld;
    struct timeval timeout = session->timeout;
    int rc = ldap_search_ext_s(ld, base, root ? LDAP_SCOPE_BASE : LDAP_SCOPE_SUBTREE, filter,
                               root ? root_attrs : attributes + 1, 0, NULL, NULL, &timeout, 2, &result);
    if (rc == LDAP_SUCCESS) {
        int count = result ? ldap_count_entries(ld, result) : 0;
        LDAPMessage *entry = count == 1 ? ldap_first_entry(ld, result) : NULL;
        if (!entry) {
            rc = count > 1 ? LDAP_SIZELIMIT_EXCEEDED : LDAP_NO_SUCH_OBJECT;
        } else {
            for (int i = root ? 0 : 1; i < (root ? 1 : attribute_count); ++i) {
                struct berval **values = ldap_get_values_len(ld, entry, attributes[i]);
                session->values[i] = values;
                if (!values) continue;
                int n = ldap_count_values_len(values);
                if (n < 0 || (n > 1 && strcmp(attributes[i], "memberOf") != 0)) {
                    clear_values(session);
                    rc = LDAP_DECODING_ERROR;
                    break;
                }
                session->counts[i] = (size_t)n;
            }
        }
    }
    if (result) ldap_msgfree(result);
    return rc;
}

int kb_ldap_read_root(KBLDAPSession *session) {
    return search(session, "", "(objectClass=*)", true);
}

bool kb_ldap_root_unavailable(int code) {
    return code == LDAP_NO_SUCH_ATTRIBUTE || code == LDAP_NO_SUCH_OBJECT || code == LDAP_INSUFFICIENT_ACCESS;
}

int kb_ldap_read_user(KBLDAPSession *session, const char *base_dn, const char *filter) {
    return search(session, base_dn, filter, false);
}

const char *kb_ldap_value(KBLDAPSession *session, const char *attribute, size_t index, size_t *length) {
    if (!length) return NULL;
    *length = 0;
    if (!session || !attribute) return NULL;
    for (int i = 0; i < attribute_count; ++i) {
        if (index < session->counts[i] && !strcmp(attribute, attributes[i])) {
            struct berval *value = session->values[i][index];
            *length = value->bv_len;
            return value->bv_val;
        }
    }
    return NULL;
}
