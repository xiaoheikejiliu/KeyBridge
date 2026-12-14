#!/bin/bash
# KeyBridge 统一交付门禁：生成与 HEAD 绑定的运行证据（verify.json + 日志）
# 用法：在 worktree 根目录运行 devtools/agent-guard/kb-verify.sh [--agent <id>] [--base <ref>]
# 退出码：0 = 全部必需步骤通过；1 = 有必需步骤失败；2 = 用法/环境错误
set -u
GUARD_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "不在 git 工作区内"; exit 2; }
cd "$ROOT"
AGENT="$(git config --get kb.agent || echo coordinator)"
BASE_REF="main"
while [ $# -gt 0 ]; do
  case "$1" in
    --agent) AGENT="$2"; shift 2;;
    --base) BASE_REF="$2"; shift 2;;
    *) echo "未知参数: $1"; exit 2;;
  esac
done

BRANCH="$(git rev-parse --abbrev-ref HEAD)"
HEAD="$(git rev-parse HEAD)"
BASE="$(git merge-base "$BASE_REF" HEAD 2>/dev/null || echo "$HEAD")"
EVID="$ROOT/.kb-evidence/$(echo "$BRANCH" | tr '/' '_')/$HEAD"
rm -rf "$EVID"; mkdir -p "$EVID"
STEPS="$EVID/steps.tsv"; : > "$STEPS"
FAILED=0
export PATH="$GUARD_DIR/guard-bin:$PATH"   # 自检运行同样处于只读拦截之下
export KB_AGENT="${KB_AGENT:-$AGENT}"
XCODEGEN="$(command -v xcodegen || echo /opt/homebrew/bin/xcodegen)"

run_step() { # <name> <required:1|0> <cmd...>
  local name="$1" req="$2"; shift 2
  local log="$EVID/$name.log" t0 rc
  t0=$(date +%s)
  "$@" > "$log" 2>&1; rc=$?
  printf '%s\t%s\t%s\t%s\n' "$name" "$rc" "$(( $(date +%s) - t0 ))" "$req" >> "$STEPS"
  if [ $rc -eq 0 ]; then echo "✓ $name"
  elif [ "$req" = 1 ]; then FAILED=1; echo "✗ $name (exit $rc) → $log"; tail -25 "$log"
  else echo "△ $name (exit $rc，非必需) → $log"; fi
}

check_clean_tree() {
  local dirty
  dirty="$(git status --porcelain --untracked-files=all -- Sources Tests Package.swift project.yml Packaging Profiles devtools)"
  [ -z "$dirty" ] || { echo "存在未提交改动，证据无法与 HEAD 绑定："; echo "$dirty"; return 1; }
}
check_guard_untouched() {
  # 门禁自身不得被 worker 修改（提交或工作区）
  git diff --quiet "$BASE" HEAD -- devtools || { echo "分支相对基点修改了 devtools/"; git diff --stat "$BASE" HEAD -- devtools; return 1; }
}
check_scope() {
  local scope="$GUARD_DIR/scopes/$AGENT.txt"
  [ "$AGENT" = coordinator ] && { echo "协调者：跳过 scope"; return 0; }
  [ -f "$scope" ] || { echo "缺少 scope 文件 $scope"; return 1; }
  "$GUARD_DIR/kb-scope.sh" --range "$BASE..HEAD" "$scope"
}
check_deps() {
  local bad=0
  grep -nE '\.package\(' Package.swift && { echo "Package.swift 出现外部依赖"; bad=1; }
  [ -e Package.resolved ] && { echo "存在 Package.resolved"; bad=1; }
  python3 - <<'PY' || bad=1
import re, sys
text = open("project.yml", encoding="utf-8").read()
m = re.search(r"^packages:\n((?:[ \t]+.*\n)+)", text, re.M)
if m:
    block = m.group(1)
    if re.search(r"\burl:", block) or re.findall(r"path:\s*(\S+)", block) != ["."]:
        print("project.yml 只允许本地包 path: ."); sys.exit(1)
PY
  return $bad
}
xcode_build_all() {
  "$XCODEGEN" generate --quiet || return 1
  local s rc=0
  for s in $(python3 -c '
import re
t = open("project.yml", encoding="utf-8").read()
blk = re.search(r"^targets:\n((?:[ \t]+.*\n|\n)+)", t, re.M).group(1)
print(" ".join(re.findall(r"^  ([A-Za-z0-9_]+):", blk, re.M)))'); do
    echo "=== xcodebuild $s ==="
    xcodebuild -project KeyBridge.xcodeproj -scheme "$s" -configuration Debug \
      -destination 'platform=macOS,arch=arm64' -derivedDataPath DerivedData \
      CODE_SIGNING_ALLOWED=NO build -quiet || { echo "✗ $s"; rc=1; }
  done
  return $rc
}
run_selftests() { # <required|optional>
  local want="$1" lvl scheme args bin rc=0
  [ -f "$GUARD_DIR/selftests.txt" ] || return 0
  while read -r lvl scheme args; do
    case "$lvl" in ''|\#*) continue;; esac
    [ "$lvl" = "$want" ] || continue
    bin="DerivedData/Build/Products/Debug/$scheme"
    echo "=== $scheme $args ==="
    [ -x "$bin" ] || { echo "产物不存在: $bin"; rc=1; continue; }
    # shellcheck disable=SC2086
    perl -e 'alarm shift; exec @ARGV' 30 "$bin" $args; local r=$?
    echo "--- exit $r"; [ $r -eq 0 ] || rc=1
  done < "$GUARD_DIR/selftests.txt"
  return $rc
}

echo "agent=$AGENT branch=$BRANCH head=${HEAD:0:7} base=${BASE:0:7}"
run_step clean_tree 1 check_clean_tree
run_step guard_untouched 1 check_guard_untouched
run_step scope 1 check_scope
run_step lint 1 python3 "$GUARD_DIR/kb-lint.py" --all
run_step deps 1 check_deps
run_step swift_build 1 swift build
run_step swift_test 1 swift test
run_step xcodebuild 1 xcode_build_all
run_step selftest_required 1 run_selftests required
run_step selftest_optional 0 run_selftests optional

git diff --name-only --no-renames "$BASE" HEAD > "$EVID/changed_files.txt"
git log --oneline "$BASE..HEAD" > "$EVID/commits.txt"

python3 - "$EVID" "$AGENT" "$BRANCH" "$HEAD" "$BASE" "$FAILED" <<'PY'
import json, re, sys, os, datetime
evid, agent, branch, head, base, failed = sys.argv[1:7]
steps = []
for line in open(os.path.join(evid, "steps.tsv"), encoding="utf-8"):
    n, rc, sec, req = line.rstrip("\n").split("\t")
    steps.append({"name": n, "exit": int(rc), "seconds": int(sec), "required": req == "1", "log": f"{n}.log"})
executed = failures = 0
p = os.path.join(evid, "swift_test.log")
if os.path.exists(p):
    t = open(p, encoding="utf-8", errors="replace").read()
    m = re.findall(r"Executed (\d+) tests?, with (\d+) failures?", t)
    if m: executed, failures = int(m[-1][0]), int(m[-1][1])
    for n, verdict in re.findall(r"Test run with (\d+) tests?.*? (passed|failed)", t):
        executed += int(n); failures += 0 if verdict == "passed" else 1
out = {
    "agent": agent, "branch": branch, "head": head, "base": base,
    "timestamp": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    "overall_exit": int(failed), "tests": {"executed": executed, "failures": failures},
    "steps": steps,
    "changed_files": open(os.path.join(evid, "changed_files.txt")).read().split(),
    "commits": open(os.path.join(evid, "commits.txt")).read().splitlines(),
}
json.dump(out, open(os.path.join(evid, "verify.json"), "w"), ensure_ascii=False, indent=2)
print(f"证据: {evid}/verify.json  tests={executed} failures={failures}")
PY
[ $FAILED -eq 0 ] && echo "VERIFY: PASS" || echo "VERIFY: FAIL"
exit $FAILED
