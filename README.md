![KeyBridge 品牌封面：面向内网 Active Directory 的 macOS 身份认证客户端](docs/assets/banner.jpeg)

<img src="Branding/KeyBridgeLogo.png" alt="KeyBridge 标志" width="80">

# KeyBridge

> 面向纯内网 Active Directory 环境的 macOS 免加域身份认证与密码同步客户端。

**KeyBridge** 旨在取代 macOS 传统的 Active Directory 绑定（AD Bind）与移动账号（Mobile Account）模式。它通过将终端纳管为标准本地账号，结合原生 Kerberos/LDAPS 协议、菜单栏代理、特权守护进程以及 `Authorization Plugin` 登录拦截机制，在不依赖任何云端 IdP（如 Entra ID、Okta）的纯内网环境中，实现 **AD 域密码、macOS 本地登录密码、登录钥匙串（Login Keychain）与 FileVault 加密卷密码** 的全链路同步。

---

## 为什么需要 KeyBridge？

在企业内网本地 AD 架构下，传统 macOS 加域模式长期面临以下痛点：

- **Windows 改密后 macOS 不同步**：员工在 Windows 终端或自助平台修改域密码后，macOS 本地密码、钥匙串与 FileVault 令牌失步，导致反复弹窗或登录失败。
- **域密码到期无感知**：缺乏原生的域密码剩余天数提醒，员工密码过期后无法在 macOS 端及时自助修改。
- **大版本升级风险高**：macOS OTA 更新易导致 AD 缓存异常、SecureToken 丢失或登录链路损坏。
- **离网办公体验差**：移动账号缓存凭据在离线与内网切换时极易出现钥匙串解锁冲突。

KeyBridge 采用 **“无损退域 + 标准本地账号 + 轻量身份同步”** 架构，从根源上消除对原生 AD 绑定的依赖。

---

## 核心特性（产品目标）

- **存量设备无损退域迁移**：安全解除 AD 绑定，将现有 AD 移动账号转为标准本地账号，完整保留原有 UID、主目录数据与 FileVault SecureToken。
- **原生 Kerberos 票据与到期提醒**：基于 DNS SRV 自动发现内网 KDC，维护 TGT 获取与后台续期；通过 LDAPS（636）+ SASL 轮询域密码到期策略，按阈值触发菜单栏状态变更与系统通知。
- **登录窗口（LoginWindow）拦截同步**：通过 `KeyBridgeAuth.bundle`（`Authorization Plugin`）接管登录认证，员工在 Windows 改密后，可直接在 macOS 登录窗口输入新域密码并完成本地账号、登录钥匙串与 FileVault 三端同步。
- **JIT 本地账号动态创建**：新设备或公用 Mac 首次通过 AD 认证登录时，自动创建本地标准账号、初始化主目录，并依据 AD 安全组映射管理员/标准用户权限。
- **AuthDB 升级自愈看门狗**：系统级 `KeyBridgeDaemon` 持续校验 `/var/db/auth.db` 中 `system.login.console` 机制链与插件代码签名，macOS 更新覆盖配置后自动快照备份并原子恢复。
- **离线容灾与管理员逃生通道**：网络探测与严格超时控制（≤ 5s），断网或域控不可达时无缝降级本地登录，并保留受控管理员绕过机制，杜绝系统锁死。
- **MDM 策略热加载与脱敏审计**：原生读取 `.mobileconfig`（Managed Preferences），所有认证与同步事件经 Apple Unified Logging 结构化脱敏记录，并回传健康状态至 MDM。

---

## 系统与环境要求

| 维度 | 要求 |
|---|---|
| **操作系统** | macOS 13 (Ventura) – macOS 27+（支持 Apple Silicon 与 Intel） |
| **目录服务** | 纯内网本地 Active Directory（无需云端 IdP） |
| **内网端口** | DNS SRV（53）、Kerberos KDC（TCP/UDP 88）、`kpasswd`（TCP/UDP 464）、LDAPS（TCP 636，强制校验企业根证书） |
| **管理平台** | 批量部署建议使用企业 MDM；无 MDM 的单机试点可手动安装客户端策略，详见[部署指南](Packaging/README.md) |

---

## 架构概览

KeyBridge 严格遵循最小权限原则，划分为用户态、特权守护态与登录认证层：

```text
[ LoginWindow / KeyBridgeAuth.bundle ] ──┐
                                         ├──▶ [ Mach XPC (TeamID + AuditToken 校验) ]
[ MenuBar UI / KeyBridgeAgent        ] ──┘                    │
                                                              ▼
                                                [ KeyBridgeDaemon (root) ]
                                                 ├── GSS / Kerberos ──▶ 内网 AD (KDC 88/464, LDAPS 636)
                                                 ├── OpenDirectory  ──▶ 本地账号 / JIT 建号
                                                 ├── Security.fw    ──▶ login.keychain-db 重加密
                                                 ├── APFS / Token   ──▶ FileVault SecureToken 刷新
                                                 └── AuthDB Watchdog──▶ /var/db/auth.db 完整性自愈
```

- **交互式架构图与数据流程图（Archify 规范）**：本地浏览器直接打开 [`docs/keybridge-prd.html`](./docs/keybridge-prd.html)（支持 Dark / Light / Blueprint 主题切换、Semantic Passport 节点详情、Upstream/Downstream 可达性追踪及 3 场景图文联动步进演练）。
- **使用教程（部署与日常使用）**：查阅 [`docs/使用教程.md`](./docs/使用教程.md)。
- **开发与虚拟机测试教程**：查阅 [`docs/TUTORIAL.md`](./docs/TUTORIAL.md)。
- **完整产品需求文档（Markdown）**：查阅 [`docs/PRD.md`](./docs/PRD.md)。

---

## 开发路线图（Roadmap）

> 状态（2026-12-16）：M01–M12 均已实现，并用 Developer ID 签名的 `.pkg` 在 macOS 27 虚拟机 + Samba AD 实验室里验收（登录插件经授权测试入口驱动）。
> 还需在真实环境确认：MDM 下发新描述文件后运行中进程的热加载（M02）、开启 FileVault 时的 SecureToken 同步（M09），以及在真实登录窗口走一遍漂移、离线和逃生场景。

### Phase 1 · MVP（退域治理与菜单栏同步）
- [x] `M01` 存量 AD 移动账号无损转标准本地账号迁移工具（保留 UID / Home / SecureToken）
- [x] `M02` MDM `.mobileconfig` 策略解析与热加载器
- [x] `M03` 基于 `GSS.framework` 的 Kerberos TGT 申请、自动续期与 `kpasswd` 改密引擎
- [x] `M04` LDAPS（636）+ SASL 域密码到期巡检与阶梯通知
- [x] `M05` `KeyBridgeAgent`（LaunchAgent）菜单栏状态展示与自助改密窗口
- [x] `M06` `KeyBridgeDaemon`（LaunchDaemon）与双向代码签名校验的 Mach XPC 服务

### Phase 2 · 核心能力（登录窗拦截与系统自愈）
- [x] `M07` `KeyBridgeAuth.bundle`（`Authorization Plugin`）接管 `system.login.console`
- [x] `M08` 首次登录 JIT 本地账号动态创建与 AD 安全组权限映射
- [x] `M09` OpenDirectory + Login Keychain + FileVault/SecureToken 三端原子协同同步
- [x] `M10` `AuthDB` 完整性巡检与 macOS OTA 升级自动自愈看门狗

### Phase 3 · 高可用与可观测性
- [x] `M11` `NWPathMonitor` 离线无感降级（≤ 5s 超时保护）与管理员本地紧急逃生通道
- [x] `M12` Apple Unified Logging 脱敏审计与 MDM 终端同步健康度回传

---

## 仓库导览

[源码模块](Sources/) · [策略模板](Profiles/) · [构建、部署与应急回退](Packaging/README.md)

```text
.
├── README.md
├── docs/
│   ├── PRD.md                    # 产品需求规格说明（Markdown）
│   └── keybridge-prd.html        # 交互式 PRD、Archify 系统架构图与数据流程图
├── Sources/                      # 工程源码
│   ├── KeyBridgeAgent/           # 菜单栏 LaunchAgent
│   ├── KeyBridgeDaemon/          # 特权 LaunchDaemon & XPC 服务
│   ├── KeyBridgeAuthPlugin/      # LoginWindow Authorization Plugin (.bundle)
│   ├── KeyBridgeMigrator/        # 退域与移动账号无损迁移 CLI
│   └── KeyBridgeShared/          # 公共协议、Kerberos/LDAPS/MDM 模块
├── Profiles/                     # 客户端与 PPPC 策略模板
└── Packaging/                    # launchd plist、签名与 .pkg 打包脚本
```

---

## 安全原则

1. **零明文落盘**：密码仅短暂驻留于受保护内存缓冲区，操作完毕立即覆写清零，严禁写入日志、plist、环境变量或命令行参数。
2. **双向 XPC 签名鉴权**：`KeyBridgeDaemon` 强制校验对端 `audit_token_t`、Apple 开发者签名与企业 TeamID，拒绝任何未授权进程调用。
3. **强制加密传输**：禁用明文 LDAP（389），所有目录通信强制使用 LDAPS（636）证书校验或 Kerberos GSSAPI 加密通道。
4. **防登录死锁底线**：认证插件内置严格超时看门狗与本地逃生通道，任何网络或服务异常均自动回退本地密码验证。

---

## 设计参考

本项目在产品场景与交互定位上参考了 Apple 官方企业部署指南（Platform SSO / Kerberos SSO）的行业实践，整体系统架构、模块实现与安全边界均针对纯内网本地 AD 场景独立设计与研发。
