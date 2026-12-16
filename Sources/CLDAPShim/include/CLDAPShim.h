#ifndef KEYBRIDGE_CLDAPSHIM_H
#define KEYBRIDGE_CLDAPSHIM_H

#include <stdbool.h>
#include <stddef.h>

// 单线程会话，所有操作返回 LDAP 结果码（0 为成功）。无需传入密码。
typedef struct KBLDAPSession KBLDAPSession;
bool kb_ldap_available(void);
const char *kb_ldap_error_string(int code); // 静态说明，不含服务器诊断或用户信息

// 只接受单个 ldaps://host[:port]；延迟至 GSSAPI bind 时连接。
int kb_ldap_open(const char *uri, int timeout_ms, KBLDAPSession **out);
void kb_ldap_close(KBLDAPSession *session);
// GSSAPI 可协商的 SASL 安全层上限；LDAPS 下恒为 0（不叠加签名/加密）。读取失败返回 -1，供回归测试核对。
long kb_ldap_sasl_max_ssf(KBLDAPSession *session);
// 每一步均传入同一截止时间的剩余毫秒数。耗尽时不再访问网络。
bool kb_ldap_is_timeout(int code);
int kb_ldap_bind_gssapi(KBLDAPSession *session, int remaining_ms);
int kb_ldap_read_root(KBLDAPSession *session, int remaining_ms);
// 仅 RootDSE 缺失或无权读取时允许根据域名推导 base DN。
bool kb_ldap_root_unavailable(int code);
int kb_ldap_read_user(KBLDAPSession *session, const char *base_dn, const char *filter, int remaining_ms);

// 仅返回最近一次成功读取的白名单属性。按长度读取非 NUL 终止的字节；
// 无值或越界返回 NULL。借用至下次查询、绑定或关闭，不可自行释放。
const char *kb_ldap_value(KBLDAPSession *session, const char *attribute, size_t index, size_t *length);

#endif
