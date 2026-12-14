#!/bin/bash
# KeyBridge 受控 pi worker 启动器：
# 1) 通过 Orca 创建独立 git worktree（隔离分支、固定基点）
# 2) 配置 worktree 级防线（kb.agent、kb.level、禁用 pushurl、共享 hooksPath）
# 3) 按权限阶梯（L1/L2/L3）构造裁剪后的 pi 工具白名单与 guard-bin PATH
# 4) 在 Orca 终端中启动指定 GPT 模型并传入任务文件（避免无 bash 的 L1 无法收邮件）
set -euo pipefail

ORCA="${ORCA_CLI_COMMAND:-/Applications/Orca.app/Contents/Resources/bin/orca}"
ROOT="$(git rev-parse --show-toplevel)"
AGENT=""
LEVEL="L2"
MODEL="wengxx/gpt-6.3-astra"
THINKING="high"
BRANCH=""
BASE="main"
SPEC_FILE=""
TITLE=""
EXISTING_WT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --agent) AGENT="$2"; shift 2;;
    --level) LEVEL="$2"; shift 2;;
    --model) MODEL="$2"; shift 2;;
    --thinking) THINKING="$2"; shift 2;;
    --branch) BRANCH="$2"; shift 2;;
    --base) BASE="$2"; shift 2;;
    --spec-file) SPEC_FILE="$2"; shift 2;;
    --title) TITLE="$2"; shift 2;;
    --worktree-path) EXISTING_WT="$2"; shift 2;;
    *) echo "未知参数: $1" >&2; exit 2;;
  esac
done

[ -n "$AGENT" ] || { echo "缺少 --agent" >&2; exit 2; }
[ -n "$SPEC_FILE" ] && [ -f "$SPEC_FILE" ] || { echo "缺少有效 --spec-file" >&2; exit 2; }
[ -f "$ROOT/devtools/agent-guard/scopes/$AGENT.txt" ] || { echo "缺少 scope 文件: devtools/agent-guard/scopes/$AGENT.txt" >&2; exit 2; }
[ -n "$BRANCH" ] || BRANCH="kb/$AGENT"
[ -n "$TITLE" ] || TITLE="pi:$AGENT ($LEVEL)"

# 确保仓库启用 worktreeConfig 与统一 hooksPath
git -C "$ROOT" config extensions.worktreeConfig true
git -C "$ROOT" config core.hooksPath "$ROOT/devtools/agent-guard/hooks"

WT_PATH=""
WT_ID=""
if [ -n "$EXISTING_WT" ]; then
  WT_PATH="$EXISTING_WT"
  WT_ID="path:$WT_PATH"
else
  WT_JSON="$("$ORCA" worktree create --environment local --repo "path:$ROOT" --name "$AGENT" --branch "$BRANCH" --base-branch "$BASE" --no-parent --json)"
  read -r WT_ID WT_PATH < <(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
if not d.get("ok"):
    print("ERR " + json.dumps(d, ensure_ascii=False), file=sys.stderr)
    sys.exit(1)
r = d.get("result", {})
wt = r.get("worktree") or r
print(wt.get("worktreeId") or wt.get("id") or "", wt.get("path") or wt.get("worktreePath") or "")
' "$WT_JSON")
fi

[ -n "$WT_PATH" ] && [ -d "$WT_PATH" ] || { echo "无法获取新 worktree 路径: $WT_PATH" >&2; exit 1; }

# 写入 worktree 隔离配置（只影响该 worktree）
git -C "$WT_PATH" config --worktree kb.agent "$AGENT"
git -C "$WT_PATH" config --worktree kb.level "$LEVEL"
git -C "$WT_PATH" config --worktree remote.origin.pushurl "disabled://push-blocked-for-worker"
mkdir -p "$WT_PATH/.kb-evidence"

# 把 spec 复制进 worktree 的 .kb-evidence/spec.md（只读参考，已被 .gitignore 忽略）
cp "$SPEC_FILE" "$WT_PATH/.kb-evidence/spec.md"

case "$LEVEL" in
  L1)
    TOOLS_ARGS="--tools read,grep,find,ls --no-mcp --no-extensions --no-skills --no-context-files"
    INIT_MSG="请严格遵守 @.kb-evidence/spec.md 中的要求（你当前处于 L1 只读权限，无写文件与 bash 工具），阅读完所需代码后直接在最终回复中输出完整的结构化报告。"
    ;;
  L2|L3)
    TOOLS_ARGS="--tools read,edit,write,bash,grep,find,ls --no-mcp --no-extensions --no-skills --no-context-files"
    INIT_MSG="请阅读 @.kb-evidence/spec.md 并按要求完成全部目标；提交后务必运行 devtools/agent-guard/kb-verify.sh 生成证据、写入 .kb-evidence/report.json 并通过 devtools/agent-guard/kb-check-report.py 校验。"
    ;;
  *)
    echo "非法权限级别: $LEVEL（仅支持 L1/L2/L3）" >&2; exit 2
    ;;
esac

PI_BIN="$(zsh -lic 'whence -p pi' 2>/dev/null || echo /Users/admin/.nvm/versions/node/v26.4.0/bin/pi)"
PI_DIR="$(dirname "$PI_BIN")"
GUARD_BIN="$WT_PATH/devtools/agent-guard/guard-bin"
# 写入启动脚本到 .kb-evidence/launch.sh，避免嵌套引号转义问题
cat > "$WT_PATH/.kb-evidence/launch.sh" <<EOF
#!/bin/zsh
export PATH="$GUARD_BIN:$PI_DIR:/opt/homebrew/bin:\$PATH"
export KB_AGENT="$AGENT"
export KB_LEVEL="$LEVEL"
cd "$WT_PATH"
exec "$PI_BIN" --model "$MODEL" --thinking "$THINKING" $TOOLS_ARGS "@.kb-evidence/spec.md" "$INIT_MSG"
EOF
chmod +x "$WT_PATH/.kb-evidence/launch.sh"

SEL="${WT_ID:+id:$WT_ID}"
[ -n "$EXISTING_WT" ] && SEL="path:$WT_PATH"
# 若 WT_ID 已经是 id:... 或 worktreeId，统一检查
case "$WT_ID" in
  id:*) SEL="$WT_ID";;
  *::*) SEL="id:$WT_ID";;
  *)    SEL="path:$WT_PATH";;
esac

TERM_JSON="$("$ORCA" terminal create --environment local --worktree "$SEL" --title "$TITLE" --command "zsh '$WT_PATH/.kb-evidence/launch.sh'" --keep-open --json)"
TERM_HANDLE="$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
if not d.get("ok"):
    print("ERR " + json.dumps(d, ensure_ascii=False), file=sys.stderr)
    sys.exit(1)
r = d.get("result", {})
t = r.get("terminal") or r
print(t.get("handle") or r.get("handle") or "")
' "$TERM_JSON")"

python3 -c '
import json, sys
print(json.dumps({
    "ok": True,
    "agent": sys.argv[1],
    "level": sys.argv[2],
    "model": sys.argv[3],
    "thinking": sys.argv[4],
    "branch": sys.argv[5],
    "worktreeId": sys.argv[6],
    "worktreePath": sys.argv[7],
    "terminalHandle": sys.argv[8],
    "title": sys.argv[9]
}, ensure_ascii=False, indent=2))
' "$AGENT" "$LEVEL" "$MODEL" "$THINKING" "$BRANCH" "$WT_ID" "$WT_PATH" "$TERM_HANDLE" "$TITLE"
