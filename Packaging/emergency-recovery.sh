#!/bin/bash
# PRD §5.2：只修复本机的 KeyBridge 登录机制，不重置系统授权数据库。
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset CDPATH

fail() { printf 'KeyBridge recovery: %s\n' "$*" >&2; exit 1; }
usage() { printf '%s\n' '用法：Packaging/emergency-recovery.sh [--dry-run | --execute]'; }
[[ $# -le 1 ]] || { usage >&2; exit 2; }
service=system/com.keybridge.daemon
right=system.login.console
plugin=/Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle
snapshots=/private/var/backups/KeyBridgeAuthDB
backups=/private/var/db/KeyBridge-Recovery
case "${1---dry-run}" in
    --dry-run)
        printf '%s\n' 'DRY RUN：仅展示，不读取 AuthDB 或写入系统。' \
            "1. 验证 root 和安全模式；停用并卸载 ${service}。" \
            "2. 读取、校验并备份 ${right} 到 ${backups} 下的独立私有目录。" \
            "3. 优先采用 ${snapshots} 中等价的受保护快照；否则仅移除精确的 KeyBridgeAuth:login 和 KeyBridgeAuth:apply,privileged，保留其余机制与顺序。" \
            "4. 回读比对规则；仅在成功确认不再引用插件后，将 ${plugin} 移到隔离目录。" \
            '5. 再次验证规则语法及内容。不会自动重启或恢复守护进程。'
        exit 0 ;;
    --execute) ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
[[ $EUID == 0 ]] || fail '--execute 需要 root'
[[ $(sysctl -n kern.safeboot) == 1 ]] || fail '请先重启到 macOS 安全模式'
umask 077

# 逐段检查，不接受符号链接、ACL、非 root 所有或可由组/其他用户写入的目录。
protected_dirs() {
    local path=$1 current='' part owner mode entries
    local parts
    IFS=/ read -r -a parts <<< "${path#/}"
    for part in "${parts[@]}"; do
        current="$current/$part"
        [[ -d $current && ! -L $current ]] || return 1
        read -r owner mode < <(stat -f '%u %Lp' "$current") || return 1
        entries=$(ls -blde "$current") || return 1
        [[ $owner == 0 && $mode =~ ^[0-7]+$ && $entries != *$'\n'* ]] || return 1
        (( (8#$mode & 0022) == 0 )) || return 1
    done
}
protected_file() {
    local path=$1 owner mode links entries
    [[ -f $path && ! -L $path ]] || return 1
    read -r owner mode links < <(stat -f '%u %Lp %l' "$path") || return 1
    entries=$(ls -blde "$path") || return 1
    [[ $owner == 0 && $mode == 600 && $links == 1 && $entries != *$'\n'* ]]
}

helper_dir=$(cd -P -- "$(dirname -- "$0")" && pwd -P) || fail '无法解析 helper 目录'
helper="$helper_dir/authdb-recovery.js"
protected_dirs "$helper_dir" && [[ -f $helper && ! -L $helper ]] || fail 'helper 路径不受保护或文件为符号链接'
read -r helper_uid helper_mode helper_links < <(stat -f '%u %Lp %l' "$helper") || fail '无法检查 helper 属主'
helper_entries=$(ls -blde "$helper") || fail '无法检查 helper ACL'
[[ $helper_uid == 0 && $helper_mode =~ ^[0-7]+$ && $helper_links == 1 && $helper_entries != *$'\n'* ]] &&
    (( (8#$helper_mode & 0022) == 0 )) || fail 'helper 须由 root 所有且不可由其他用户修改'
check_rule() { osascript -l JavaScript "$helper" "$@"; }

protected_dirs "${backups%/*}" || fail '备份父目录不安全'
if [[ ! -e $backups && ! -L $backups ]]; then mkdir -m 0700 "$backups"; fi
protected_dirs "$backups" && [[ $(stat -f '%Lp' "$backups") == 700 ]] || fail '备份目录不安全'
work=$(mktemp -d "$backups/recovery.XXXXXXXX")
# 即使失败也保留诊断和原始规则，不自动写回可能已损坏的登录机制。
trap 'printf "恢复记录及备份：%s\n" "$work" >&2' EXIT

launchctl print system >/dev/null || fail '无法读取 launchd 系统域'
launchctl disable "$service" || fail '无法停用守护进程'
if launchctl print "$service" > /dev/null 2>&1; then
    launchctl bootout "$service" || fail '无法卸载守护进程'
fi
if launchctl print "$service" > /dev/null 2>&1; then fail '守护进程仍在 launchd 中注册'; fi

before="$work/system.login.console.before.plist"
target="$work/system.login.console.target.plist"
read_rule() {
    security authorizationdb read "$right" > "$1" || fail "无法读取 $right"
    plutil -lint -- "$1" || fail "规则不是有效 plist：$1"
}
read_rule "$before"
action=$(check_rule prepare "$before" "$target") || fail '原始规则不安全，未修改 AuthDB'
[[ $action == remove || $action == unchanged ]] || fail '未知恢复计划'
if [[ $action == remove ]]; then
    if protected_dirs "$snapshots" && [[ $(stat -f '%Lp' "$snapshots") == 700 ]]; then
        candidate="$work/system.login.console.snapshot-target.plist"
        for snapshot in "$snapshots"/system.login.console-*.plist; do
            protected_file "$snapshot" && plutil -lint -s -- "$snapshot" || continue
            decision=$(check_rule select-snapshot "$target" "$snapshot" "$candidate") || fail '无法保存快照目标'
            case "$decision" in
                skip) continue ;;
                selected) target=$candidate; printf '%s\n' '采用已验证的受保护快照。'; break ;;
                *) fail '未知快照选择结果' ;;
            esac
        done
    fi
    # 回退与快照使用相同的写前门禁：校验将提交的私有副本，而非其来源。
    plutil -lint -- "$target" || fail '最终目标不是合法 plist'
    check_rule validate-target "$target" "$before" || fail '最终目标规则不安全，未修改 AuthDB'
    read_rule "$work/system.login.console.prewrite.plist"
    check_rule unchanged "$work/system.login.console.prewrite.plist" "$before" || fail '规则已变化，请人工核查'
    write_ok=1
    security authorizationdb write "$right" < "$target" || write_ok=0
    if ((!write_ok)); then printf '%s\n' '写入结果不确定；须回读确认。' >&2; fi
fi
read_rule "$work/system.login.console.readback.plist"
check_rule verify "$work/system.login.console.readback.plist" "$target" || fail 'AuthDB 未确认恢复，不隔离插件'

if [[ -e $plugin || -L $plugin ]]; then
    protected_dirs "$plugin" || fail '插件路径不安全，请人工隔离'
    [[ $(stat -f '%d' "$plugin") == "$(stat -f '%d' "$work")" ]] || fail '隔离须在同一文件系统进行'
    mv -- "$plugin" "$work/KeyBridgeAuth.bundle"
fi
read_rule "$work/system.login.console.after.plist"
check_rule verify "$work/system.login.console.after.plist" "$target" || fail '最终规则未通过验证'
printf '%s\n' '已验证原生登录机制；守护进程保持停用。请在重新部署前验证本地管理员登录。'
