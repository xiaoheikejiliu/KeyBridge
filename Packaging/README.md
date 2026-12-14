# KeyBridge 部署与应急回退

## 构建产物

- `./Packaging/build.sh --dry-run` 只打印命令；不需要 XcodeGen、构建缓存或签名证书。
- 在专用 macOS 构建机上，`./Packaging/build.sh --unsigned` 生成仅用于检查的包。生产构建须同时用 `--sign-app`、`--sign-pkg` 指定 Team `HX9QCZ9RCK` 的完整 Developer ID Application / Developer ID Installer 证书名称。产物默认为 `.build/packaging/KeyBridge-<版本>.pkg`，可用 `--output` 指定用户可写目录。暂存与清理仅在 macOS 用户私有临时目录下进行；目录身份不符时跳过清理并报错。脚本不会安装产物或执行安装钩子。
- 包内为 macOS 13+ 的 arm64 / x86_64 Release 产物。生产发布前须另行完成 Apple 公证、装订和 MDM 试点验证。预装/后装钩子仅支持当前启动卷；不会加载服务，不会注册登录机制。现有 `/usr/local/bin` 如由非 root 所有、可由非 root 写入或为符号链接，安装会拒绝；不要为绕开检查而批量改动已有工具的权限。

## MDM 策略与健康状态

1. 从 `Profiles/` 复制模板，经已批准的设备级 MDM 下发。按实际环境配置目录端点、受信 CA 和固定 KDC 路由。后台允许规则只匹配 TeamID `HX9QCZ9RCK`，也会覆盖同一团队签名的其他后台项；下发前须确认该范围符合组织策略。PPPC 仍分别约束二进制路径或 Bundle ID 与签名。PPPC 默认不授予完全磁盘访问；在试点证明确有需要时，替换原策略并仅为需要的签名进程调整授权。
2. 当前源码中 M08 组映射尚未接入 Managed Preferences，M07 登录插件仍是占位实现；M10/M12 的库也不等同于 Daemon 已接线。不要凭打包或模板校验结果就启用登录注入、自愈写入或提权。启用前必须验证断网、本地管理员登录和回退路径。
3. 将 `mdm-extension-attribute.sh` 作为 MDM 扩展属性脚本。它只读 `/Library/Application Support/KeyBridge/health.json`，且只输出 `状态|days=…|authdb=…|sync=…` 的单行 `<result>`。文件缺失、损坏、超限或 schema 不兼容时返回 `UNKNOWN`。用 `KEYBRIDGE_HEALTH_FILE` 指定本地临时 JSON 做只读验证。

## 安全模式回退

默认运行 `emergency-recovery.sh` 只预览。需要实际回退时，先暂停 MDM 的重部署、自愈或后台服务重新启用策略，进入 macOS 安全模式，然后由授权管理员以 root 从受信、不可由普通用户修改的位置运行此脚本及同目录的 `authdb-recovery.js`（显式 `--execute`）。helper 须由 root 所有，不允许符号链接，且所在目录及其父目录须受 root 保护。脚本只处理当前启动系统，不适用于离线挂载卷或恢复环境。

脚本优先采用 M10 的 `/private/var/backups/KeyBridgeAuthDB` 下的 root 私有快照（目录 `0700`、文件 `0600`）；须与精确移除 `KeyBridgeAuth:login` 后的当前规则等价。无可用快照时使用最小修改。无论选择哪条路径，均在写入前对最终提交文件重新校验 plist 语法、规则类型和机制。若规则无效、缺少原生登录锚点、有其他 KeyBridgeAuth 引用或回读不符，停止并保留备份，不猜测或重置 AuthDB。

工作记录、原始规则及隔离的插件保留在 `/private/var/db/KeyBridge-Recovery` 下。脚本不会自动恢复 Daemon、重新安装插件或重启。恢复后先验证本地管理员登录再恢复纳管；不要直接把包含故障插件引用的原规则写回。

## 本地验收（无安装）

运行 `Packaging/check.py`（Python 3，仅测试使用）、提交后运行 `devtools/agent-guard/kb-verify.sh`。验收只做静态检查、dry-run 和临时文件夹具，不改系统目录、服务状态或 AuthDB；不运行真实发布构建、部署钩子和回退执行模式。
