# KeyBridge 使用与 macOS 虚拟机测试教程

> 本文档基于 KeyBridge 当前仓库源码与打包脚本编写，涵盖**测试环境搭建（macOS 虚拟机 + 内网 AD 联通）**、**构建与签名**、**MDM 策略下发**、**安装与服务激活**、**日常使用与迁移 CLI**、**登录窗拦截验证**以及**安全模式应急回退**。

---

## 1. 为什么强烈建议先用 macOS 虚拟机测试？

KeyBridge 会深入系统认证与权限层：
- 向 `/Library/PrivilegedHelperTools/`、`/Library/LaunchDaemons/`、`/Library/LaunchAgents/`、`/Library/Security/SecurityAgentPlugins/` 和 `/usr/local/bin/` 写入受 `root:wheel` 保护的系统文件；
- 开启 `authDBRepairEnabled` 后，守护进程会修改 `/var/db/auth.db` 的 `system.login.console` 登录认证链；
- 退域迁移工具 `keybridge-migrate` 会修改 OpenDirectory 本地账号属性并执行 AD 退域。

在宿主机直接试验存在锁死登录窗或污染本地账号的风险。**先在 macOS 虚拟机（配合快照）中走通完整闭环，再上企业 MDM 试点终端**，是最安全高效的做法。

---

## 2. 搭建测试用 macOS 虚拟机

### 2.1 宿主机前置条件
- Apple Silicon（`arm64`）Mac，开启虚拟化支持（`sysctl -n kern.hv_support` 返回 `1`）
- 宿主机系统建议 macOS 13 (Ventura) 及以上（目标虚拟机系统需满足 `Packaging/requirements.plist` 要求：**macOS 13.0+**）
- 预留至少 **50–80 GB** 可用磁盘空间（macOS IPSW 镜像约 14–16 GB + 虚拟机磁盘）

以下提供两种常用方案，任选其一即可。

### 方案 A：使用 Tart（推荐，支持 CLI 快照与克隆）

1. **安装 Tart**：
   ```bash
   brew tap openai/tools
   brew trust openai/tools
   brew install openai/tools/tart
   ```
   > 说明：`tart` 已由原 `cirruslabs/cli` 迁移至 `openai/tools`。若本机配置了代理且拉取 GHCR 较慢，可改用下述 `--from-ipsw` 方式从 Apple CDN 直连下载恢复镜像。
2. **创建虚拟机**：
   - 方式 1（直接拉取官方基础镜像，视网络情况而定）：
     ```bash
     tart clone ghcr.io/cirruslabs/macos-sequoia-base:latest keybridge-test
     ```
   - 方式 2（使用本机或下载的 macOS `.ipsw` 离线恢复包创建全新虚拟机）：
     ```bash
     # 下载或指定本地 Restore.ipsw，创建 60GB 磁盘的干净系统
     tart create keybridge-test --from-ipsw=/path/to/UniversalMac_Restore.ipsw --disk-size=60
     ```
3. **启动并完成初始化向导**：
   ```bash
   tart run keybridge-test
   ```
   在虚拟机 GUI 中创建一个**本地管理员账号**（例如短名 `localadmin`，作为应急逃生与部署账号），并在「系统设置 -> 通用 -> 共享」中按需开启「远程登录 (SSH)」。
4. **制作干净快照（关键）**：
   关闭虚拟机后，克隆一份基线镜像，后续随时可秒级还原：
   ```bash
   tart clone keybridge-test keybridge-test-clean
   ```
5. **向虚拟机传输产物与配置**：
   可通过 `tart run --dir=share:/path/to/KeyBridge keybridge-test` 挂载共享目录（在虚拟机内位于 `/Volumes/My Shared Files/share`），或通过 `scp` 传输 `.pkg` 与 `.mobileconfig`。

### 方案 B：使用 UTM（纯图形界面，适合手动交互测试）

1. **安装 UTM**：
   ```bash
   brew install --cask utm
   ```
2. **新建 macOS 虚拟机**：
   - 打开 UTM -> 点击 **+** -> 选择 **Virtualize** -> **macOS**；
   - 选择已有 `.ipsw` 恢复镜像（或点击自动下载最新 macOS IPSW）；
   - 分配建议配置：**4 核 CPU / 8 GB 内存 / 64 GB 磁盘**；
   - 网络模式选择 **Bridged（桥接）** 或 **Shared Network**，确保虚拟机能解析并直连内网 AD；
   - 启用「目录共享」指向本项目的 `Profiles/` 与 `.build/packaging/` 目录。
3. **保存基线快照**：完成系统初始化并创建 `localadmin` 后，先关闭虚拟机并复制一份 `.utm` 包作为备份。

---

## 3. 准备内网 Active Directory 测试环境

KeyBridge 依赖纯内网 AD，且**严格禁止明文 LDAP（389）**。请确保虚拟机内满足以下网络与证书条件：

| 协议 / 端口 | 用途 | 校验要求 |
|---|---|---|
| **DNS (53)** | 查询 `_kerberos._tcp.<REALM>` 与 `_kerberos._udp.<REALM>` SRV 记录 | 若无 SRV 记录，须在策略中配置 `kdcOverrides` 并同步部署 `/etc/krb5.conf` |
| **Kerberos KDC (TCP/UDP 88)** | TGT 申请与续期 | 系统时间与 AD 域控偏差需 **≤ 5 分钟** |
| **kpasswd (TCP/UDP 464)** | 在线修改 AD 域密码 | 必须可达；若固定 KDC，须与 `kdcOverrides` 主机集合一致 |
| **LDAPS (TCP 636)** | SASL/GSSAPI 绑定查询密码到期时间、账号状态与 `memberOf` | **强制校验证书主机名与企业根 CA** |

### 在虚拟机内信任企业根 CA 证书
生产环境请用 **MDM 下发**根证书（`com.apple.security.root` 载荷），MDM 下发的根证书对 SSL 完全受信。

手动测试时要注意 macOS 27 的两个限制（实验室实测）：

- **手动安装**的描述文件里的根证书，对 SSL 策略只记为「未指定」（`security dump-trust-settings -d` 可见 `Policy OID: SSL → kSecTrustSettingsResultUnspecified`），LDAPS 握手仍会被拒（`-9825`）。
- 修改系统信任设置必须在**图形会话**里由管理员输入密码确认；`sudo` 或远程 shell 里执行会直接失败（`-60005`）。

因此请在虚拟机桌面的「终端」里以管理员身份运行（会弹出密码框）：
```bash
security add-trusted-cert -d -r trustRoot -p ssl /path/to/corp-root-ca.cer
# 确认 SSL 策略下已受信（应输出 certificate verification successful）
security verify-cert -c /path/to/dc1.pem -p ssl -s dc1.ad.example.com
```
并在虚拟机内做一次基础连通性预检：
```bash
# 1. 验证 DNS SRV（将 ad.example.com 替换为你的实际域名）
dig +short SRV _kerberos._tcp.ad.example.com

# 2. 验证 LDAPS 636 端口与证书链
openssl s_client -connect dc1.ad.example.com:636 -servername dc1.ad.example.com </dev/null
```

---

## 4. 构建或获取安装包（.pkg）

仓库 `.build/packaging/KeyBridge-0.1.0.pkg` 若已存在且已签名可直接使用；如需重新构建，见 `Packaging/build.sh`：

1. **仅预览构建命令（不生成产物）**：
   ```bash
   ./Packaging/build.sh --dry-run
   ```
2. **构建正式签名包（Team ID `HX9QCZ9RCK`）**：
   > 注意：`KeyBridgeDaemon` 的 XPC 鉴权与 `AuthDBWatchdog` 的插件完整性校验均绑定了 Apple 开发者证书 Team ID `HX9QCZ9RCK`（见 `Sources/KeyBridgeShared/XPC/XPCCodeSigningRequirement.swift`）。实际可运行验证需使用签名构建；`--unsigned` 仅用于结构检查。
   ```bash
   ./Packaging/build.sh \
     --sign-app "Developer ID Application: <名称> (HX9QCZ9RCK)" \
     --sign-pkg "Developer ID Installer: <名称> (HX9QCZ9RCK)"
   ```
   构建产物默认输出至 `.build/packaging/KeyBridge-<版本>.pkg`（通用二进制 `arm64 + x86_64`，支持 macOS 13+）。
3. **公证并装订（浏览器下载、双击安装时必须做；MDM 下发的包一般可以不做，仍建议做）**：
   ```bash
   ./Packaging/notarize.sh --check-only          # 只做本地签名预检，不联系 Apple
   ./Packaging/notarize.sh --release <tag>       # 公证、装订，并覆盖上传到该 GitHub Release
   ```
   首次运行会询问开发者账号的 Apple ID，并由 `notarytool` 提示输入 App 专用密码，凭据只存进本机登录钥匙串。
4. **本地静态与夹具验收（无系统写入）**：
   ```bash
   python3 Packaging/check.py
   ```

---

## 5. 配置并下发设备策略（.mobileconfig）

> **重要机制说明**：`KeyBridgeAgent` 和 `KeyBridgeDaemon` 默认均以 `managedOnly: true` 读取偏好（`Sources/KeyBridgeShared/Config/ConfigStore.swift`），因此 **`defaults write com.keybridge.client ...` 不会生效**，必须通过 `.mobileconfig` 在 `Forced` 域下发。

### 5.1 编辑客户端策略文件
复制 `Profiles/com.keybridge.client.example.mobileconfig` 为 `com.keybridge.client.mobileconfig`，修改以下关键字段：

```xml
<key>adDomain</key><string>corp.example.com</string>
<key>kerberosRealm</key><string>CORP.EXAMPLE.COM</string>
<key>kdcOverrides</key><array/>
<key>ldapsHost</key><string>dc1.corp.example.com</string>
<key>ldapsPort</key><integer>636</integer>
<key>passwordExpiryWarningDays</key><array><integer>14</integer><integer>7</integer><integer>3</integer></array>
<key>ticketRenewThreshold</key><integer>1800</integer>
<key>networkTimeout</key><integer>5</integer>
<key>allowManualSync</key><false/>
```

安全与高阶策略键（建议**分阶段开启**）：

| 键名 | 默认值 | 作用与建议 |
|---|---|---|
| `allowJITAdminElevation` | `false` | 是否允许首次登录 JIT 建号时提升为本地管理员（需配合 `adminGroups` 完整 DN） |
| `adminGroups` / `blockedGroups` / `deniedNames` | `[]` | AD 安全组完整 DN 白名单 / 拒绝建号组 / 拒绝的本地短名（最多 256 项） |
| `authDBRepairEnabled` | `false` | 是否允许 Daemon 自动将 `KeyBridgeAuth` 写入 `/var/db/auth.db`。**首次安装请保持 `false`**，确认服务与逃生通道正常后再改为 `true` |
| `emergencyEscapeEnabled` | `false` | 是否允许本地管理员逃生绕过登录插件 |
| `emergencyEscapeAccounts` | `[]` | 允许逃生的本地管理员短名白名单（精确匹配、区分大小写，如 `["localadmin"]`） |
| `emergencyEscapeTrigger` | 省略 | 可选触发标记；省略时只要命中管理员与白名单即可绕过 |

> **关于 `kdcOverrides` 的特别说明**：若 `kdcOverrides` 非空（如 `["kdc1.corp.example.com:88"]`），系统内 `/etc/krb5.conf` 必须配置与之完全一致的 `[realms]` 段落（含 `kdc` 与 `kpasswd_server = <host>:464`），否则 `KerberosRoutingVerifier` 会拒绝请求以防路由绕过。

### 5.2 安装描述文件（在 macOS 虚拟机中）
- **企业 MDM 环境**：通过 MDM 设备通道下发 `com.keybridge.client.mobileconfig`（以及按需修改后的 `Profiles/com.keybridge.pppc.example.mobileconfig`）。
  - 注意：`com.keybridge.pppc.example.mobileconfig` 默认将 `SystemPolicyAllFiles`（完全磁盘访问）设为 `Deny`，并批准 Team `HX9QCZ9RCK` 的后台服务管理项；如特定同步/迁移场景确需完全磁盘访问，须替换而非叠加该 PPPC 策略。
- **单机 / 虚拟机手动试点**：
  1. 双击已准备好的 `com.keybridge.client.mobileconfig`（或在终端用 `open com.keybridge.client.mobileconfig`）；
  2. 打开 **系统设置 -> 隐私与安全性 -> 描述文件**（或搜索「设备管理」），找到「KeyBridge 客户端策略」并点击安装确认；
  3. 验证是否已成为受管强制策略：
     ```bash
     profiles status -type configuration
     ```

---

## 6. 在虚拟机中安装与激活服务

1. **执行 `.pkg` 安装**：
   ```bash
   sudo installer -pkg /path/to/KeyBridge-0.1.0.pkg -target /
   ```
   > **安装安全前提**：`preinstall` 钩子会校验 `/Applications/KeyBridgeAgent.app`、`/Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle`、`/Library/PrivilegedHelperTools/com.keybridge.daemon`、`/usr/local/bin/keybridge-migrate`、`/Library/Application Support/KeyBridge` 及其父目录均不能是符号链接、不能由非 root 所有或被组/其他用户写入（`/Applications` 允许 `root:admin`）。

   安装后脚本（`postinstall`）仅校验并加固权限，**不会自动拉起服务，也不会修改 `/var/db/auth.db`**。

2. **立即激活 Daemon 与 Agent（或直接重启虚拟机）**：
   ```bash
   # 1) 检查并引导系统级特权 Daemon
   sudo launchctl print system/com.keybridge.daemon || \
     sudo launchctl bootstrap system /Library/LaunchDaemons/com.keybridge.daemon.plist

   # 2) 为当前图形登录用户引导菜单栏 Agent（用实际数值 UID 替换，切勿用 root 的 0）
   USER_UID=$(id -u)
   sudo launchctl print "gui/${USER_UID}/com.keybridge.agent" || \
     sudo launchctl bootstrap "gui/${USER_UID}" /Library/LaunchAgents/com.keybridge.agent.plist
   ```
   > 注：`com.keybridge.daemon` 设置了 `RunAtLoad`，开机即由 launchd 拉起并常驻（异常退出会自动重启），以便系统更新重置登录规则后，在登录窗口阶段、首次登录前完成 AuthDB 自愈；它同时仍响应 Mach XPC 请求。升级安装后旧进程不会自动替换，需重启或执行 `sudo launchctl kickstart -k system/com.keybridge.daemon`。

---

## 7. 日常使用与功能验证

### 7.1 菜单栏代理（`KeyBridgeAgent`）
启动后右上角菜单栏出现 KeyBridge 标志（正常时原色；临期告警右下角加橙点；已过期加红点；离线或未知时整体变淡），点击可查看：
- **域 / Realm / Kerberos 票据状态 / 域密码剩余天数 / 服务健康状态**
- **上次成功同步时间与结果**
- 操作入口：
  1. **登录域账号**：输入域账号（不含 `@域名`）和域密码，向 AD KDC 申请并维护 Kerberos TGT。
  2. **修改域密码**：输入域账号、当前域密码（需与当前本地密码一致）和新域密码，通过 `kpasswd (464)` 修改 AD 密码后，经 XPC 协同更新本地密码和 `login.keychain-db`。
  3. **手动同步密码**：仅当策略中 `allowManualSync = true` 时启用，用于手工将本地密码和登录钥匙串同步为当前域密码。
  4. **立即刷新**：重新读取受管配置、刷新 TGT 状态与 LDAPS 密码到期天数。

> **写入待核实保护**：若改密或同步过程中发生超时/结果不确定（`writeReview` 提示），界面会锁定后续改密/同步按钮防止重复改密导致失步；核实 AD 实际密码后点击「我已核实上次写入结果」即可解锁。

### 7.2 存量 AD 移动账号退域迁移（`keybridge-migrate`）

如果测试机当前已绑定 AD 并存在移动账号（Mobile Account），可使用 `/usr/local/bin/keybridge-migrate` 进行无损迁移。

1. **只读扫描（安全，无副作用）**：
   ```bash
   /usr/local/bin/keybridge-migrate scan
   # 或指定用户并输出 JSON
   /usr/local/bin/keybridge-migrate scan --user alice --json
   ```
2. **生成迁移计划（只读预览）**：
   ```bash
   /usr/local/bin/keybridge-migrate plan --user alice
   # 若需保留通过 AD 组获得的本地管理员权限，加 --preserve-effective-admin
   ```
   常见阻断码（exit `10`）：
   - `guiSession`：目标用户当前正处于图形会话登录中，须注销后切换至其他管理员账号或 SSH 执行；
   - `binding`：当前未检测到有效 AD 绑定；
   - `home` / `secureToken` / `fileVault`：主目录归属异常、缺少 SecureToken 或 FileVault 校验未通过。
3. **执行真实迁移（`--execute` 高安全门禁）**：
   真实执行（`run --execute`）受 `WriteAuthorization` 严格保护，必须同时满足：
   - 以 `root`（`sudo`）运行 Release 编译产物；
   - 设置环境变量 `KEYBRIDGE_ALLOW_SYSTEM_WRITE=1`；
   - 存在由管理员带外预置的授权清单 `/private/var/db/com.keybridge.client/approval.plist`（目录 `0700`、文件 `0600`、`root:wheel`、无 ACL/符号链接），且其 `host`（`IOPlatformUUID`）、`qualifiedBuild`（`kern.osversion`）、`expires`、`user`、`guid`、`actions` 等与当前主机及迁移计划完全一致。
   ```bash
   sudo KEYBRIDGE_ALLOW_SYSTEM_WRITE=1 \
     /usr/local/bin/keybridge-migrate run --user alice --execute
   ```
   退域时，程序从已审批且重新核对的记录中取得网络用户名。管理员无需提供域密码。请分别核对 Mac 的绑定状态和域控的计算机对象。即使 Mac 已解除绑定，域控仍可能保留该对象。不要为了完成本机迁移而手动删除它。

   中断后先记录 `operationID`、CLI 退出码、`phase`、`rollback` 和退域状态。文本输出中的 `dsconfigad` 对应 JSON 的 `detach`。只有 `stage=exit` 的 `code` 是退域命令的正常退出码，`stage=signal` 的 `code` 是信号编号。`beforeSnapshot` 或 `launchRequested` 不能证明命令已启动。`verificationOnly` 表示本次仅复验。即使命令退出码为 0，也须检查最终的 `phase` 并完成本人登录验证。

#### 7.2.1 退出 14 或中断后的管理员恢复

1. **先保住访问。** 让独立本地管理员保持登录，确认系统卷能恢复。保留写前备份和当前失败现场。不要重跑原迁移、重复退域、删除操作目录、手工拼回目录属性、重置目标密码或修改卷授权。
2. **核对操作。** 使用本次输出中的 UUID，核实设备、系统版本、目标及原动作清单。只读查看检查点和客户端绑定状态。不要打印整个事务日志或用户备份。

   ```bash
   sudo /usr/bin/plutil -extract point xml1 -o - "/private/var/db/com.keybridge.client/migration/<UUID>/journal.plist"
   /usr/sbin/dsconfigad -show
   ```

   请域管理员独立核对原计算机对象。对照原始 UID、GUID、主组、Home 归属和 ACL。缺少有效操作编号、检查点、有效审批或可恢复备份，或者证据矛盾时，停止写入并升级处理。
3. **按检查点处置。** `backedUp`、`localVerified` 或 `rolledBack` 会先核对日志与实际状态，再尝试补偿或确认回滚。`unbindIntent` 与 `machineVerified` 只复验最终状态，不再次调用退域命令。即使最后一个本地步骤已确认，也不能据此认定退域成功。已是 `manualIntervention` 时停止，不重复调用。
4. **需要复核时只执行一次。** 确认目标已注销，使用已核验的受保护 Release 构建和与原事务相符的本次审批。过期审批由授权方重新签发，禁止手改。将占位符替换为原 UUID。

   ```bash
   sudo KEYBRIDGE_ALLOW_SYSTEM_WRITE=1 \
     /usr/local/bin/keybridge-migrate run --resume <UUID> --execute
   ```

5. **按实际结果收尾。** 退出 13 且 `rollback=verified` 表示产品已验证回滚。退出 0 且 `phase=machineVerified` 后仍须由目标本人在断网重启后登录原桌面，核对 UID、GUID、Home、文件内容、权限、令牌及适用的卷解锁。退出 14、仍绑定、目标无法登录或检查点不一致均须停止迁移写入。保留独立管理员与失败副本，交由授权的设备及域管理员按下节判断是否能恢复业务。

#### 7.2.2 已转换但仍绑定时的管理员灾备恢复

以下流程适用于已获授权、能恢复完整客户机备份且域机器信任仍有效的环境。它不重放退域命令。缺少可还原的写前备份、恢复权限、加密卷恢复能力或可信的域侧对照时，保留原机和独立管理员，转交灾备负责人。

1. 记录原操作编号、检查点、审批对应的机器和账号。确认客户端仍绑定，域管理员核对原计算机对象和机器信任是否已变化。保留原事务目录所在的受限整机副本，禁止把用户记录或认证资料另行导出。
2. 暂停业务写入，让用户退出。对照备份时间确认后续新增或更改的业务文件。使用已批准的备份工具保存需要回填的数据和元数据清单。核对目录边界、内容摘要、属主、组、模式、ACL、扩展属性及链接。涉及系统状态、目录记录、钥匙串或无法确认的冲突时，交由对应的恢复负责人处置。
3. 正常关闭受影响的客户机。使用现有灾备平台恢复同一设备写前的完整系统和数据卷，保留当前域控。虚拟机应核对机型、磁盘和固件文件的身份与备份摘要，确保原机与恢复机不会同时上线。先由独立管理员检查设备、绑定、本地移动记录、Home 和域服务。如信任不符或数据缺失则隔离恢复机，停止后续操作。
4. 在目标退出时，通过受支持的备份恢复功能按清单回填增量。先确认目标路径安全且无冲突，不覆盖更新的数据。对照原清单完整验证权限和有效访问。不得用整体改属主或移除 ACL 消除差异。
5. 由目标本人在真实登录窗口先在线登录，再断开域控重启并重新登录。核对新会话的 UID、GUID、原 Home、Finder、钥匙串、业务读写、令牌和卷解锁能力。恢复连接后复核域状态。未通过时保留两套副本并停止。分别记录业务恢复与产品事务结果，恢复旧环境不代表原事务已回滚或迁移成功。以后若需迁移，应重新扫描和审批。

### 7.3 开启并验证登录窗口插件（`KeyBridgeAuth.bundle`）

1. **先配置逃生通道**：在 `.mobileconfig` 中设置 `emergencyEscapeEnabled = true`，并将虚拟机本地管理员短名加入 `emergencyEscapeAccounts`（如 `["localadmin"]`），重新安装描述文件。
2. **建议此时再做一次虚拟机快照**（已安装 `.pkg` + 未改 AuthDB）。
3. **开启 AuthDB 自愈写入**：将 `.mobileconfig` 中的 `authDBRepairEnabled` 改为 `true` 并更新安装。
4. **等待最多 60 秒**（`AuthDBWatchdog` 巡检周期为 60s），确认机制已注入到 `builtin:authenticate` 之前：
   ```bash
   security authorizationdb read system.login.console | grep -A3 -B1 KeyBridgeAuth
   ```
   预期会看到有序的 `KeyBridgeAuth:login` 与 `KeyBridgeAuth:apply,privileged`，且 `/private/var/backups/KeyBridgeAuthDB/` 下已生成原始规则快照。
5. **建议测试的 4 个登录窗场景**：
   - **密码漂移同步**：在 Windows/AD 端把测试用户密码改为 `NewPass`，在 macOS 虚拟机登录窗输入新密码 -> 认证对话框里出现「域密码已更新。请输入旧的 Mac 登录密码…」输入框（macOS 27 的新版对话框要先点「使用密码…」才会出现「好」按钮）-> 输入旧本地密码并确认 -> 登录成功后本地密码、钥匙串同步为 `NewPass`。
     - 输入框有 120 秒时限，不占 5 秒网络预算；超时按放行处理，随后系统会用新密码校验本地账号，所以这次登录会失败，重试即可。
     - 点「取消」会取消本次登录；旧密码输错时同步不会执行，这次登录同样失败，重新登录会再次询问。
     - 排查：`log show --last 10m --predicate 'subsystem == "com.keybridge.client" AND category == "authPlugin"'` 会记录输入框的退出路径（`ok-button`、`cancel-button`、`empty-input`、`deactivated` 等），不含口令。
     - 同步结果看 `category == "sync"`：成功时依次是 `keychain worker finished: 0` 和 `event=passwordSync outcome=success`。工作进程的其他退出码：10 账号或身份切换失败、11 钥匙串路径不安全、12 输入无效、13 无法启动或超时、14 钥匙串改口令失败。
     - 钥匙串没同步上时，macOS 登录后会把旧钥匙串改名为 `~/Library/Keychains/login_renamed_1.keychain-db` 并新建空钥匙串（不弹任何提示）。看到这个文件说明那次同步失败，旧数据都在改名后的文件里。
   - **JIT 首次登录建号**：使用从未登录过该虚拟机的 AD 账号在登录窗输入域凭据 -> 自动创建标准本地账号与主目录并进入桌面。
   - **断网容灾**：断开虚拟机虚拟网卡，尝试在登录窗用本地密码登录 -> 应在 `networkTimeout`（≤ 5 秒）内无感降级到本地验证放行。
   - **管理员逃生**：使用 `emergencyEscapeAccounts` 中的 `localadmin` 登录，应直接走本地逃生通道。

---

## 8. 日志排查与 MDM 健康状态

1. **查看统一日志（Unified Logging，已脱敏，不含口令与用户名明文）**：
   ```bash
   log show --predicate 'subsystem == "com.keybridge.client"' --last 15m
   # 或实时流式跟踪
   log stream --predicate 'subsystem == "com.keybridge.client"' --level debug
   ```
   支持分类（`category`）：`config`、`kerberos`、`directory`、`xpc`、`migration`、`agent`、`authPlugin`、`jit`、`sync`、`authDB`、`network`、`observability`。

2. **检查 MDM 健康快照文件**：
   `KeyBridgeDaemon` 会原子写入 `/Library/Application Support/KeyBridge/health.json`。可直接运行 MDM 扩展属性脚本采集单行结果：
   ```bash
   ./Packaging/mdm-extension-attribute.sh
   # 输出示例：<result>OK|days=14|authdb=healthy|sync=2026-12-14T14:30:00Z</result>
   ```
   也可在本地用临时 JSON 验证脚本输出：
   ```bash
   KEYBRIDGE_HEALTH_FILE=/tmp/test-health.json ./Packaging/mdm-extension-attribute.sh
   ```

---

## 9. 应急回退（Safe Mode 安全模式恢复）

若因策略配置不当或环境异常导致登录异常，KeyBridge 提供了只移除自身机制而不破坏系统原生 AuthDB 链路的恢复脚本：

1. **暂停 MDM 对 `KeyBridge` 的自动重部署与 `authDBRepairEnabled` 策略**；
2. **进入 macOS 安全模式**（虚拟机可通过启动参数 `-x` 或长按电源选项进入，脚本会强制校验 `sysctl -n kern.safeboot == 1`）；
3. **预览回退计划（默认 dry-run，无修改）**：
   ```bash
   ./Packaging/emergency-recovery.sh --dry-run
   ```
4. **执行回退**（须以 `root` 从受 `root` 保护、无符号链接的目录运行，且同目录须包含 `authdb-recovery.js`）：
   ```bash
   sudo ./Packaging/emergency-recovery.sh --execute
   ```
   脚本会停用并卸载 `system/com.keybridge.daemon`，优先从 `/private/var/backups/KeyBridgeAuthDB` 还原等价快照（或精确剥离 `KeyBridgeAuth:login` 与 `KeyBridgeAuth:apply,privileged`），回读校验原生 `loginwindow:login` 与 `builtin:authenticate` 锚点存在后，将插件隔离至 `/private/var/db/KeyBridge-Recovery/`。
5. 验证本地管理员登录正常后，再排查日志与配置决定是否重新部署。
