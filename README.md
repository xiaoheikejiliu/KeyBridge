# macOS 自研 XCreds 身份同步客户端（PRD & Archify 架构可视化）

> 面向企业内网本地 Active Directory（无云 IdP）环境的 macOS 退域身份同步、登录窗拦截与密码/钥匙串/FileVault 协同治理方案。

## 仓库内容

| 文件路径 | 说明 |
|---|---|
| [`xcreds-prd.html`](./xcreds-prd.html) | **单文件零依赖交互式 PRD（Archify "The Evidence Console" 规范）**。在任意现代浏览器中直接双击打开，支持 Dark Console / Light Mode / Blueprint 三主题切换、12 模块检索过滤、交互式系统架构图（18 节点 / 5 信任域 / Semantic Passport / 上下游可达性追踪 / SVG 导出）、3 场景图文联动数据流程图与可持久化 Go/No-Go 验收清单。 |
| [`docs/PRD.md`](./docs/PRD.md) | 完整 Markdown 版产品需求文档，便于在 GitHub 网页端直接阅读、评审与版本 Diff。 |

## 核心设计摘要

1. **痛点根治**：彻底告别 macOS 传统 AD 绑定与移动账号（Mobile Account）引发的“Windows 改密后 macOS 登录密码不同步、到期无提醒、登录钥匙串死锁、FileVault 令牌失配”问题。
2. **推荐落地路线**：先执行退域并将现有 AD 移动账号无损转为标准本地账号（保留 UID、主目录数据与 SecureToken），通过 MDM `.mobileconfig` 下发域控与策略参数，再分三期交付自研客户端：
   - **一期（MVP）**：`LaunchAgent` 菜单栏代理 + `LaunchDaemon` 特权守护 + Kerberos/LDAPS 密码过期提醒与手动同步 + 退域迁移引擎。
   - **二期（核心）**：`Authorization Plugin` 接管 `LoginWindow` + Windows 改密后登录即同步 + JIT 本地账号动态创建 + Login Keychain & FileVault/SecureToken 协同更新 + AuthDB 系统升级自愈。
   - **三期（增强）**：离线兜底与本地紧急逃生通道 + Unified Log 审计上报与 MDM 状态回传。
3. **可视化规范**：系统架构图与数据流程图均按 [`tt-a1i/archify`](https://github.com/tt-a1i/archify) 设计规范构建（固定 7 色语义词汇、Mono-forward 排版、Semantic Passport、Upstream/Downstream 追踪与步进图文联动）。

## 本地预览

```bash
git clone https://github.com/xiaoheikejiliu/macos-xcreds.git
cd macos-xcreds
open xcreds-prd.html
```
