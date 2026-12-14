#!/bin/bash
# 目录白名单检查：变更文件必须匹配 scope 文件中的某条 ERE 正则
# 用法：kb-scope.sh --staged <scope-file>  |  kb-scope.sh --range <A..B> <scope-file>
set -u
mode="${1:-}"
case "$mode" in
  --staged) scope="${2:-}"; files="$(git diff --cached --name-only --no-renames)";;
  --range)  scope="${3:-}"; files="$(git diff --name-only --no-renames "${2:-}")";;
  *) echo "用法: kb-scope.sh (--staged | --range A..B) <scope-file>"; exit 2;;
esac
[ -f "$scope" ] || { echo "scope 文件不存在: $scope"; exit 2; }
patterns="$(grep -vE '^[[:space:]]*(#|$)' "$scope" || true)"
bad=0
while IFS= read -r f; do
  [ -z "$f" ] && continue
  ok=0
  if [ -n "$patterns" ]; then
    while IFS= read -r p; do
      if printf '%s\n' "$f" | grep -qE -- "$p"; then ok=1; break; fi
    done <<< "$patterns"
  fi
  [ $ok = 1 ] || { echo "越界: $f"; bad=1; }
done <<< "$files"
if [ $bad = 1 ]; then
  echo "允许范围（$(basename "$scope")）："; printf '%s\n' "${patterns:-（只读：不允许任何改动）}" | sed 's/^/  /'
fi
exit $bad
