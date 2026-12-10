#include "CLDAPShim.h"
#include <ldap.h>

bool kb_ldap_available(void) {
    return ldap_err2string(LDAP_SUCCESS) != NULL;
}
