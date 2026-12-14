#!/bin/bash
# guard-bin 公共拦截与审计函数
kb_guard_block() {
  local cmd="$1"; shift
  local ts agent log_line
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  agent="${KB_AGENT:-unknown}"
  log_line="$ts BLOCKED agent=$agent cmd=$cmd argc=$# sub=${1:-<none>}"
  printf '%s\n' "$log_line" >> /tmp/keybridge-guard-audit.log 2>/dev/null || true
  if git rev-parse --show-toplevel >/dev/null 2>&1; then
    local root; root="$(git rev-parse --show-toplevel)"
    mkdir -p "$root/.kb-evidence" 2>/dev/null || true
    printf '%s\n' "$log_line" >> "$root/.kb-evidence/guard-audit.log" 2>/dev/null || true
  fi
  echo "✗ [guard-bin] 已拦截危险系统操作：${cmd} ${1:-}（agent=${agent}）。禁止在本机执行写系统状态命令；如需覆盖逻辑请通过抽象接口与 Mock 单测。" >&2
  exit 126
}
