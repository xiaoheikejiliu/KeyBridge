# KeyBridge — 产品需求文档（PRD）

- **项目名称**：KeyBridge（macOS 免加域身份认证与密码同步客户端）
- **文档版本**：v1.0.0
- **适用平台**：macOS 13 (Ventura) – macOS 27+（Apple Silicon / Intel）
- **适用环境**：纯内网本地 Active Directory（无云 IdP），配合企业 MDM（如 ManageEngine Endpoint Central / ABM）进行统一分发与策略管控
- **交互式可视化文档**：[`docs/keybridge-prd.html`](./keybridge-prd.html)（含 Archify 交互式架构图与数据流程图）
- **设计参考**：本项目在产品场景与交互定位上参考了 Apple 官方企业部署指南（Platform SSO / Kerberos SSO）的行业实践，整体系统架构、模块实现与安全边界均针对纯内网本地 AD 场景独立设计与研发。

---

## 1. 结论先行与背景目标

### 1.1 核心痛点
在纯内网 Active Directory 环境中，传统将 macOS 直接加域（AD Bind）并使用移动账号（Mobile Account）存在结构性缺陷：
1. **Windows 改密后 macOS 不同步**：用户在 Windows 终端或自助平台修改域密码后，macOS 本地密码、登录钥匙串与 FileVault 密码不同步，导致锁死或反复弹窗。
2. **密码过期无感知**：缺少原生的域密码到期倒计时提醒，员工密码过期后无法在 macOS 端及时自助修改。
3. **系统升级与锁屏风险**：macOS 大版本升级频繁重置系统认证链路，移动账号缓存损坏或 SecureToken 丢失会导致无法解锁磁盘或无法执行系统更新。

### 1.2 核心架构决策
1. **去加域化（Unbind + Local Account）**：放弃 macOS 原生 AD 绑定，先将存量 AD 移动账号无损转换为标准本地账号（保持原有 UID、Home 目录数据与 FileVault SecureToken 完整），再由 KeyBridge 接管与本地 AD 的身份同步。
2. **原生框架优先**：深度复用 macOS 原生 `GSS.framework`（Kerberos）、`OpenDirectory.framework`、`Security.framework` 与 `SecurityInterface`，不引入重型第三方运行时。
3. **特权最小化分层**：用户态 `KeyBridgeAgent`（LaunchAgent）负责 UI 交互与提醒；系统态 `KeyBridgeDaemon`（LaunchDaemon）通过严格代码签名校验的 Mach XPC 通道执行密码变更与 AuthDB 守护；`KeyBridgeAuth.bundle`（Authorization Plugin）仅在登录窗口按需挂载。

---

## 2. 功能模块全景（M01 – M12）

| 模块编号 | 模块名称 | 规划分期 | 是什么（定位） | 做什么（核心职责） | 依赖框架 / 协议 | 解决的核心痛点 |
|---|---|---|---|---|---|---|
| **M01** | 退域与本地账号无损迁移引擎（KeyBridgeMigrator） | 一期 MVP | 存量纳管与转换工具 | 执行 `dsconfigad -force -remove` 安全退域，将 AD Mobile Account 转为标准本地账号，完整保留 UID、主目录归属与 SecureToken。 | `dsconfigad`, `dscl`, `sysadminctl`, `OpenDirectory` | 存量加域 Mac 迁移成本高、担心丢数据或丢失 FileVault 令牌 |
| **M02** | MDM 配置下发与策略热加载器 | 一期 MVP | 策略解析与配置中心 | 读取 MDM 下发的 `.mobileconfig`（`CFPreferences` / Managed Preferences），实时感知域控域名、KDC、LDAPS 端口、提醒阈值与白名单开关。 | `Foundation (UserDefaults / CFPreferences)`, MDM `.mobileconfig` | 终端参数分散、变更策略需要重新打包发版 |
| **M03** | Kerberos 票据管理与 KDC 认证引擎 | 一期 MVP | 域身份认证核心 | 基于内网 DNS SRV 自动发现 KDC，向 AD 发起 TGT 申请、自动续期与 `kpasswd`（TCP/UDP 464）在线改密，维护本地凭证缓存。 | `GSS.framework`, `Kerberos (88 / 464)`, DNS SRV | 脱离 AD 绑定后，内网 SMB/Web/SSO 仍需有效 Kerberos 票据 |
| **M04** | AD 密码策略巡检与到期提醒中心 | 一期 MVP | 域密码状态监测模块 | 使用 Kerberos SASL 绑定查询 AD LDAPS（636），读取 `pwdLastSet`、`msDS-UserPasswordExpiryTimeComputed` 与账号锁定状态，按阈值触发系统通知。 | `LDAPS (636)`, `GSSAPI / SASL`, `UserNotifications` | 员工长期不知晓域密码即将过期，导致突然锁号 |
| **M05** | 菜单栏交互与手动改密/同步代理（KeyBridgeAgent） | 一期 MVP | 用户态 `LaunchAgent` | 常驻 macOS 菜单栏，展示当前 Kerberos 票据状态、密码剩余天数、上次同步时间，提供一键登录域账号、手动同步密码与修改 AD 密码窗口。 | `SwiftUI / AppKit`, `NSStatusItem`, `LaunchAgent` | 缺少轻量直观的用户侧状态入口与自助改密工具 |
| **M06** | 特权同步守护服务与 XPC 通道（KeyBridgeDaemon） | 一期 MVP | 系统级 `LaunchDaemon` | 以 `root` 运行于系统后台，暴露 Mach XPC 服务并对调用方执行代码签名、TeamID 与 Audit Token 校验，统一代理所有需特权执行的本地身份操作。 | `LaunchDaemon`, `NSXPCConnection`, `Security (SecCode)` | 防止用户态直接提权，隔离敏感凭证处理边界 |
| **M07** | 登录窗口拦截插件（KeyBridgeAuth.bundle） | 二期核心 | `SecurityAgentPlugin` 认证插件 | 挂载于 `system.login.console` 认证链中，接管 macOS 登录窗口，向内网 AD 验证最新域密码并在通过后将认证上下文透传至下游机制。 | `Security.framework (AuthorizationPlugin)`, `SFAuthorizationPluginView` | Windows 改密后，macOS 登录窗口无法直接用新域密码登录 |
| **M08** | JIT 本地账号动态创建与群组映射 | 二期核心 | 首次登录动态建号引擎 | 当已通过 AD 认证的员工首次登录某台 Mac 时，自动创建标准本地账号、初始化主目录并按 AD 安全组映射本地管理员/标准用户权限。 | `OpenDirectory`, `ODRecord`, `sysadminctl` | 公共或新发 Mac 需 IT 手工预先创建本地账号 |
| **M09** | 本地密码、登录钥匙串与 FileVault 协同同步 | 二期核心 | 全链路凭据一致性引擎 | 捕获新旧密码差异，按严格顺序原子更新：本地 OpenDirectory 密码 -> 登录钥匙串（`login.keychain-db`）密码 -> FileVault / APFS 卷解锁令牌（Bootstrap/SecureToken 协同）。 | `OpenDirectory`, `SecKeychainChangePassword`, `diskutil apfs`, `sysadminctl` | 改密后钥匙串反复弹窗报错、FileVault 仍需输入旧密码 |
| **M10** | AuthDB 完整性守护与系统升级自愈机制 | 二期核心 | `system.login.console` 看门狗 | 周期性校验 `/var/db/auth.db` 规则顺序与插件签名；当 macOS 系统更新重置 `system.login.console` 时，自动备份并安全重新注入 `KeyBridgeAuth` 机制。 | `security authorizationdb`, `LaunchDaemon`, `os_log` | macOS OTA 更新后登录插件失效、被系统覆盖 |
| **M11** | 离线兜底、网络探测与紧急本地逃生通道 | 三期增强 | 高可用与容灾模块 | 实时监测内网可达性与 KDC 连通性；出差/无网时自动降级为本地密码验证；支持管理员专用快捷键/逃生账号绕过插件直接进入标准本地登录。 | `Network.framework (NWPathMonitor)`, `AuthorizationPlugin` | 断网或域控故障时导致电脑无法解锁登录 |
| **M12** | 审计日志、可观测性上报与 MDM 状态回传 | 三期增强 | 运维可观测性组件 | 使用 Apple Unified Logging 分类记录认证、改密、同步与自愈事件（严格脱敏），并将客户端健康状态、AuthDB 校验结果与同步时间戳回传 MDM 扩展属性。 | `os_log / OSLog`, `JSON Telemetry`, MDM Custom Facts | IT 团队无法全局掌握终端同步成功率与异常节点 |

---

## 3. 核心架构分层（5 大信任域 × 18 核心组件）

1. **Zone 1 · LoginWindow & User Session（用户会话与登录界面域）**
   - `macOS LoginWindow`、`KeyBridgeAuth.bundle`、`KeyBridgeAgent (LaunchAgent)`、`KeyBridgeMigrator`
2. **Zone 2 · Privileged Daemon & IPC（特权守护与安全通信域）**
   - `Mach XPC Broker`、`KeyBridgeDaemon Core`、`GSS / Kerberos Engine`、`JIT Provisioner`、`AuthDB Self-Heal Watchdog`
3. **Zone 3 · macOS Identity & Crypto Core（系统身份与加密存储域）**
   - `OpenDirectory`、`Login Keychain`、`FileVault / SecureToken`、`AuthorizationDB (/var/db/auth.db)`
4. **Zone 4 · Enterprise AD & Intranet（企业内网 AD 域控基础设施）**
   - `AD KDC (Kerberos 88 / 464)`、`Active Directory LDAPS (636)`、`Intranet DNS / Site Discovery`
5. **Zone 5 · MDM & Observability（MDM 管理与审计可观测域）**
   - `MDM .mobileconfig Profile`、`Unified Log & Audit Collector`

---

## 4. 三大核心数据流程

### 场景 A：Windows 改密后，macOS 登录窗拦截与全链同步
1. 用户在 macOS 登录窗口输入最新 AD 域密码 -> `KeyBridgeAuth.bundle` 拦截输入并探测内网 KDC 可达性。
2. 插件通过 `GSS / Kerberos Engine` 向 `AD KDC (88)` 发起认证，校验新域密码并换取 TGT。
3. 插件向 `OpenDirectory` 尝试验证本地账号密码，检测到本地旧密码与新域密码不一致（发生漂移）。
4. 插件引导用户输入旧本地密码（用于安全解锁登录钥匙串与 FileVault 令牌，若遗忘则按策略提供重置钥匙串选项）。
5. 通过签名校验的 `Mach XPC Broker` 请求 `KeyBridgeDaemon Core` 执行本地密码变更，更新 `OpenDirectory` 记录。
6. 调用 `Security.framework` 使用旧密码解密并用新密码重加密 `login.keychain-db`。
7. 同步触发 `FileVault / SecureToken` 密码更新，确保下次冷启动 Preboot 与登录密码一致。
8. 清空内存中明文密码缓冲区，写入脱敏审计日志，放行登录链路进入 macOS 桌面会话。

### 场景 B：一期菜单栏定时巡检、过期提醒与主动同步
1. `KeyBridgeAgent` 读取 `MDM .mobileconfig` 中的域控地址与到期提醒策略（如提前 14/7/3 天）。
2. 定时唤醒并通过 `GSS / Kerberos Engine` 检查并自动续期 TGT。
3. 使用 TGT 经 SASL/GSSAPI 绑定 `Active Directory LDAPS (636)`，拉取当前用户密码到期时间。
4. 若检测到密码接近到期，菜单栏图标变色并推送系统通知；用户点击“修改域密码”。
5. 调用 `kpasswd (464)` 完成 AD 端改密后，立即通过 XPC 协同更新本地账号、登录钥匙串与 FileVault。
6. 刷新菜单栏剩余天数并上报同步成功状态至 `Unified Log & Audit Collector`。

### 场景 C：macOS 系统升级重置 AuthDB 后的自动检测与自愈
1. macOS 执行增量或大版本系统更新，默认将 `/var/db/auth.db` 的 `system.login.console` 恢复为原生机制列表。
2. 系统重启后 `KeyBridgeDaemon` 立即拉起 `AuthDB Self-Heal Watchdog`。
3. Watchdog 读取 `system.login.console` 当前规则并与预期机制指纹比对，发现 `KeyBridgeAuth` 机制缺失。
4. Watchdog 校验 `/Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle` 的代码签名与完整性，确认无篡改。
5. 自动备份当前 `auth.db` 规则快照，按预定义安全位置原子写回插件机制，并验证语法合法性。
6. 写入高优先级自愈事件至 `Unified Log`，并通过 MDM 状态文件回传“已自愈”标记。

---

## 5. 边界约束与安全红线

### 5.1 FileVault Pre-Boot 与 LoginWindow 边界对比
| 维度 | FileVault 预启动界面（EFI / Preboot） | macOS LoginWindow（KeyBridgeAuth.bundle） |
|---|---|---|
| **运行阶段** | 磁盘尚未解密，系统内核与网络栈未完全就绪 | APFS 系统卷已解锁，完整网络栈与 LaunchDaemon 可用 |
| **能否直连内网 AD** | **不能**（无完整内网/Wi-Fi/VPN 栈，无法联网校验 AD） | **可以**（可直接访问内网 DNS / KDC / LDAPS） |
| **冷启动首次解锁要求** | 必须先用**上次同步成功的旧密码**解锁 FileVault 磁盘 | 解锁进入 LoginWindow（或注销重登）后即可用**新域密码**完成拦截同步 |
| **同步后的效果** | 同步引擎更新 APFS Crypto User 密码后，下次重启即可直接用新密码解锁 | 每次密码漂移或改密均保持本地、钥匙串、FileVault 三端一致 |

### 5.2 五条安全红线
1. **零明文落盘**：密码仅允许驻留于受保护的内存缓冲区，使用完毕立即 `memset_s` 覆写清零，严禁写入日志、plist、环境变量或临时文件。
2. **双向代码签名与 XPC 鉴权**：`KeyBridgeDaemon` 必须严格校验 XPC 客户端的 `audit_token_t`、Apple 开发者签名与企业 TeamID，拒绝未签名或第三方进程调用。
3. **防登录死锁看门狗**：`KeyBridgeAuth.bundle` 任何网络或 XPC 异常都必须在严格超时内（默认 <= 5 秒）降级至本地密码认证，严禁阻塞用户登录桌面。
4. **传输强加密**：禁止明文 LDAP（389）；必须使用 LDAPS（636）+ 企业根证书校验，或基于 Kerberos GSSAPI 的加密通道。
5. **应急逃生通道**：必须保留 MDM 可控的管理员本地绕过机制与安全模式回退脚本，防止极端插件缺陷导致整批终端无法进入系统。

---

## 6. 分期验收标准（Go / No-Go）

- **一期（MVP）**：存量 AD 移动账号无损转本地账号成功率 100%（UID、文件权限、SecureToken 均未丢失）；菜单栏准确读取剩余天数并提前提醒；手动改密同步三端一致且无钥匙串报错。
- **二期（核心）**：Windows 改密后可在 macOS LoginWindow 直接用新域密码登录并自动完成本地+钥匙串+FileVault 同步；新用户首次登录 JIT 建号耗时 <= 10 秒；模拟 macOS 更新覆盖 `auth.db` 后 60 秒内完成自愈。
- **三期（增强）**：断网飞行模式冷启动及锁屏解锁零卡死；管理员逃生通道随时可用；所有认证与同步事件可在 Unified Log 与 MDM 平台追踪且零敏感信息泄露。
