#ifndef KEYBRIDGE_CLDAPSHIM_H
#define KEYBRIDGE_CLDAPSHIM_H

#include <stdbool.h>

// 只验证系统 LDAP 库已链接，不初始化目录连接。
bool kb_ldap_available(void);

#endif
