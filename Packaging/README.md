# KeyBridge 部署与应急回退

## 构建产物

- `./Packaging/build.sh --dry-run` 只打印命令；不需要 XcodeGen、构建缓存或签名证书。
- 在专用 macOS 构建机上，`./Packaging/build.sh --unsigned` 生成仅用于检查的包。生产构建须同时用 `--sign-app`、`--sign-pkg` 指定 Team `HX9QCZ9RCK` 的完整 Developer ID Application / Developer ID Installer 证书名称。产物默认为 `.build/packaging/KeyBridge-<版本>.pkg`，可用 `--output` 指定用户可写目录。暂存与清理仅在 macOS 用户私有临时目录下进行；目录身份不符时跳过清理并报错。脚本不会安装产物或执行安装钩子。
- 包内为 macOS 13+ 的 arm64 / x86_64 Release 产物。生产发布前须另行完成 Apple 公证、装订和 MDM 试点验证。预装/后装钩子仅支持当前启动卷；不会加载服务，不会注册登录机制。现有 `/usr/local/bin` 如由非 root 所有、可由非 root 写入或为符号链接，安装会拒绝；不要为绕开检查而批量改动已有工具的权限。

## 公证

`./Packaging/notarize.sh` 先在本地预检：安装包要有 Developer ID Installer 签名和可信时间戳，包内每个可执行文件都要有团队签名、强化运行时和时间戳。预检通过后提交 Apple 公证，等待结果；通过后装订票据，用 `spctl` 确认结果为 `Notarized Developer ID`，并在包旁写出 `.sha256`。

- 首次运行会询问开发者账号的 Apple ID（团队 `HX9QCZ9RCK`），再由 `notarytool` 提示输入 App 专用密码。凭据只存进本机登录钥匙串，配置名默认 `keybridge-notary`，不进命令行参数。
- `--check-only` 只做预检，不联系 Apple；`--release <tag>` 会在装订后覆盖上传 GitHub Release 里的 pkg 和 `.sha256`。
- 公证没通过时，脚本会打印 Apple 返回的问题清单。
- MDM 下发的包不带下载隔离属性，Gatekeeper 不做公证检查，一般可以不公证；浏览器下载后双击安装时必须公证。仍建议发布前都做公证。

## 下发设备策略

从[客户端策略模板](../Profiles/com.keybridge.client.example.mobileconfig)复制一份，替换示例域名，确认 LDAPS 主机、受信 CA 与 KDC 路由。保留 `allowJITAdminElevation=false` 和空 `adminGroups`；模板不会自行启用 JIT 提权或注册登录机制。

- **有 MDM（批量）**：通过设备通道向试点组下发客户端描述文件，确认生效后再分批部署已签名、公证的 `.pkg`。按需单独下发 [PPPC 与后台项模板](../Profiles/com.keybridge.pppc.example.mobileconfig)：后台项规则匹配 Team `HX9QCZ9RCK` 的所有签名后台项；PPPC 则约束路径或 Bundle ID 与签名，默认不授予完全磁盘访问。
- **无 MDM（单机／试点）**：管理员打开已核验来源的客户端 `.mobileconfig`，在「系统设置」中搜索「描述文件」或「设备管理」，检查内容后批准安装。仅打开文件不算安装。该设备级描述文件把 `com.keybridge.client` 写在 `Forced` 下，因此手动安装后同样是强制受管偏好；`defaults write` 不能替代。此方式不等于 MDM 注册，也不能替代需要 MDM 的 PPPC 授权。

## 安装后激活服务

管理员确认包的签名、公证和策略后安装 `.pkg`，或由 MDM 下发包。`postinstall` 只校验并加固包内入口，不加载服务、不修改 `/var/db/auth.db`。Daemon 可随下次启动注册并按 XPC 请求启动；Agent 随下次 Aqua 登录加载。若要在当前会话生效，以下命令仅供**目标设备**的授权管理员使用（MDM 的 root 脚本无需 `sudo`）：

1. 用 `sudo launchctl print system/com.keybridge.daemon` 检查注册状态。仅在服务尚未注册时执行 `sudo launchctl bootstrap system /Library/LaunchDaemons/com.keybridge.daemon.plist`，再用 `print` 确认。按需启动的 Daemon 不必一直显示为 running。
2. 针对已登录的目标图形用户，用该用户的数值 UID **替换 `<uid>`**（不是 MDM 脚本的 root UID）。用 `sudo launchctl print gui/<uid>/com.keybridge.agent` 检查；未注册时执行 `sudo launchctl bootstrap gui/<uid> /Library/LaunchAgents/com.keybridge.agent.plist`，再用 `print` 确认。没有图形会话时等待用户登录，不要把 Agent 加载到 `system` 域。

服务注册不等于启用登录插件。扩大部署前，应在试点设备验证断网登录、本地管理员登录和回退路径。

## MDM 健康状态

将 `mdm-extension-attribute.sh` 作为 MDM 扩展属性脚本。它只读 `/Library/Application Support/KeyBridge/health.json`，且只输出 `状态|days=…|authdb=…|sync=…` 的单行 `<result>`。文件缺失、损坏、超限或 schema 不兼容时返回 `UNKNOWN`。用 `KEYBRIDGE_HEALTH_FILE` 指定本地临时 JSON 做只读验证。

## 安全模式回退

默认运行 `emergency-recovery.sh` 只预览。需要实际回退时，先暂停 MDM 的重部署、自愈或后台服务重新启用策略，进入 macOS 安全模式，然后由授权管理员以 root 从受信、不可由普通用户修改的位置运行此脚本及同目录的 `authdb-recovery.js`（显式 `--execute`）。helper 须由 root 所有，不允许符号链接，且所在目录及其父目录须受 root 保护。脚本只处理当前启动系统，不适用于离线挂载卷或恢复环境。

脚本优先采用 M10 的 `/private/var/backups/KeyBridgeAuthDB` 下的 root 私有快照（目录 `0700`、文件 `0600`）；须与精确移除 `KeyBridgeAuth:login` 和 `KeyBridgeAuth:apply,privileged` 后的当前规则等价。即使只残留其中一项或存在重复，也只移除这两种精确匹配项，保留其他机制的顺序。`loginwindow:login` 与 `builtin:authenticate` 必须各出现一次（可带 `,privileged`），且前者在先。无可用快照时使用最小修改。无论选择哪条路径，均在写入前对最终提交文件重新校验 plist 语法、规则类型和机制。若规则无效、缺少原生登录锚点、有其他 KeyBridgeAuth 引用或回读不符，停止并保留备份，不猜测或重置 AuthDB。

工作记录、原始规则及隔离的插件保留在 `/private/var/db/KeyBridge-Recovery` 下。脚本不会自动恢复 Daemon、重新安装插件或重启。恢复后先验证本地管理员登录再恢复纳管；不要直接把包含故障插件引用的原规则写回。

## 本地验收（无安装）

运行 `Packaging/check.py`（Python 3，仅测试使用）、提交后运行 `devtools/agent-guard/kb-verify.sh`。验收只做静态检查、dry-run 和临时文件夹具，不改系统目录、服务状态或 AuthDB；不运行真实发布构建、部署钩子和回退执行模式。
