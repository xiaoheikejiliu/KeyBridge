# 安装钩子的共享清单；由 preinstall / postinstall source。
health_dir='/Library/Application Support/KeyBridge'
bundle_dirs=(/Applications/KeyBridgeAgent.app /Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle)
executables=("${bundle_dirs[0]}/Contents/MacOS/KeyBridgeAgent" "${bundle_dirs[1]}/Contents/MacOS/KeyBridgeAuth"
    /Library/PrivilegedHelperTools/com.keybridge.daemon /usr/local/bin/keybridge-migrate /usr/local/bin/keybridge-admin)
resources=("${bundle_dirs[0]}/Contents/Resources/AppIcon.icns" "${bundle_dirs[0]}/Contents/Resources/KeyBridgeLogo.png"
    "${bundle_dirs[1]}/Contents/Resources/KeyBridgeLogo.png")
plists=(/Library/LaunchAgents/com.keybridge.agent.plist /Library/LaunchDaemons/com.keybridge.daemon.plist)

fail() { printf 'KeyBridge Installer: %s\n' "$*" >&2; exit 1; }
require_live_install() {
    [[ $EUID == 0 && ${3:-} == / ]] || fail '仅支持由 root Installer 安装到当前启动卷'
}

# 拒绝符号链接、非 root 所有、可由其他人写入的祖先与目标，以及 ACL 或硬链接文件。
# macOS 的 /Applications 可为 root:admin 且允许管理员组写入，仅对此父目录例外。
check_path() {
    local type=$1 path=$2 current='' part mode owner group links entries
    local parts
    IFS=/ read -r -a parts <<< "${path#/}"
    for part in "${parts[@]}"; do
        current="$current/$part"
        [[ ! -L $current ]] || fail "不接受符号链接：$current"
        [[ -e $current ]] || return 0
        if [[ $current == "$path" && $type == f ]]; then
            [[ -f $current ]] || fail "不是普通文件：$current"
        else
            [[ -d $current ]] || fail "不是目录：$current"
        fi
        read -r owner group mode links < <(stat -f '%u %g %Lp %l' "$current") || fail "无法检查：$current"
        entries=$(ls -blde "$current") || fail "无法检查 ACL：$current"
        [[ $owner == 0 && $mode =~ ^[0-7]+$ && $entries != *$'\n'* ]] || fail "不安全的属主、权限或 ACL：$current"
        if [[ $current == /Applications && $group == 80 ]]; then
            (( (8#$mode & 0002) == 0 )) || fail "允许任意用户写入：$current"
        else
            (( (8#$mode & 0022) == 0 )) || fail "允许非 root 写入：$current"
        fi
        if [[ $current == "$path" && $type == f && $links != 1 ]]; then fail "不接受硬链接：$current"; fi
    done
}
