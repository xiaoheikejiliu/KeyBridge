#!/bin/bash
# 构建部署包，不执行安装或任何安装钩子。
set -euo pipefail
unset CDPATH

fail() { printf 'build: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' '用法：Packaging/build.sh [--dry-run] [--output <dir>]' \
        '       [--unsigned | --sign-app "Developer ID Application: … (HX9QCZ9RCK)"' \
        '                     --sign-pkg "Developer ID Installer: … (HX9QCZ9RCK)"]'
}

root=$(cd -- "$(/usr/bin/dirname -- "$0")/.." && pwd -P)
output="$root/.build/packaging"
dry_run=0 unsigned=0 sign_app='' sign_pkg=''
while (($#)); do
    case "$1" in
        --dry-run) dry_run=1; shift ;;
        --unsigned) unsigned=1; shift ;;
        --sign-app|--sign-pkg|--output)
            (($# >= 2)) && [[ -n $2 && $2 != --* ]] || fail "$1 需要参数"
            case "$1" in
                --sign-app) sign_app=$2 ;;
                --sign-pkg) sign_pkg=$2 ;;
                --output) output=$2 ;;
            esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) fail "未知参数：$1" ;;
    esac
done
team=HX9QCZ9RCK
if ((unsigned)); then
    [[ -z $sign_app && -z $sign_pkg ]] || fail '--unsigned 不可与签名选项并用'
elif [[ -n $sign_app || -n $sign_pkg ]] || ((!dry_run)); then
    [[ $sign_app == 'Developer ID Application: '*" ($team)" &&
       $sign_pkg == 'Developer ID Installer: '*" ($team)" ]] || fail "须同时指定 Team $team 的完整 Application 和 Installer 身份"
else
    # 无需证书即可预览整个流程；实际构建不允许隐式 unsigned。
    printf '%s\n' 'dry-run：预览未签名流程；实际构建须选 --unsigned 或同时指定两个签名身份。'
fi

# 在创建目录前验证物理路径，包括已经存在的祖先；不允许经路径穿越写到系统位置。
[[ $output == /* ]] || output="$PWD/$output"
if ((!dry_run)); then
    ((EUID != 0)) || fail '请勿以 root 构建'
    command -v xcodegen >/dev/null || fail '未找到 xcodegen'
    base=$output
    suffix=''
    while [[ ! -d $base ]]; do
        [[ ! -e $base && ! -L $base ]] || fail '输出目录不可用'
        base=${base%/}
        part=${base##*/}
        [[ -n $part && $part != . && $part != .. ]] || fail '输出目录路径不明确'
        suffix="/$part$suffix"
        base=$(/usr/bin/dirname -- "$base")
    done
    base=$(cd -- "$base" && pwd -P)
    output="${base%/}$suffix"
    home=$(cd -- "$HOME" && pwd -P)
    temp=$(cd -- "$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)" && pwd -P)
    [[ $output == "$root/"* || $output == "$home/"* || $output == "$temp/"* ]] ||
        fail '输出目录必须位于工作区、用户主目录或 macOS 用户临时目录下'
    /bin/mkdir -p -- "$output"
    # 不在用户指定的输出路径下构建或递归清理。只使用系统提供的当前用户私有临时目录。
    source "$root/Packaging/build-workspace.sh"
    umask 077
    create_workspace "$temp" || fail '无法创建并验证私有暂存目录'
    trap 'status=$?; cleanup_workspace "$work" "$work_identity" || { ((status != 0)) || status=1; }; exit "$status"' EXIT
    trap 'exit 1' HUP INT TERM
    umask 022
else
    work='<macOS-user-temp>/keybridge-build.<temp>'
fi

run() {
    if ((dry_run)); then
        # macOS 自带 bash 3.2 在 UTF-8 区域下用 %q 会把多字节字符拆成非法字节；
        # 在 C 区域下统一输出 $'\NNN' 转义，路径含中文时仍是合法、可 eval 的 ASCII。
        local LC_ALL=C
        printf '  %q' "$1"; shift
        printf ' %q' "$@"; printf '\n'
    else
        "$@"
    fi
}

run xcodegen generate --no-env --spec "$root/project.yml"
for target in KeyBridgeAgent KeyBridgeDaemon KeyBridgeMigrator KeyBridgeAdmin KeyBridgeAuthPlugin; do
    run /usr/bin/xcodebuild -project "$root/KeyBridge.xcodeproj" -scheme "$target" \
        -configuration Release -destination 'generic/platform=macOS' -derivedDataPath "$work/DerivedData" \
        'ARCHS=arm64 x86_64' ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO build
done

products="$work/DerivedData/Build/Products/Release"
if ((!dry_run)); then
    # 授权插件的旧密码界面依赖主 nib：SFAuthorizationPluginView 初始化时加载 NSMainNibFile，失败即返回 nil。
    main_nib=$(/usr/libexec/PlistBuddy -c 'Print :NSMainNibFile' "$products/KeyBridgeAuth.bundle/Contents/Info.plist" 2>/dev/null) ||
        fail '授权插件 Info.plist 缺少 NSMainNibFile'
    [[ -e "$products/KeyBridgeAuth.bundle/Contents/Resources/$main_nib.nib" ]] || fail "授权插件缺少主 nib：$main_nib.nib"
fi
stage="$work/root"
agent="$stage/Applications/KeyBridgeAgent.app"
daemon="$stage/Library/PrivilegedHelperTools/com.keybridge.daemon"
migrator="$stage/usr/local/bin/keybridge-migrate"
admin_tool="$stage/usr/local/bin/keybridge-admin"
plugin="$stage/Library/Security/SecurityAgentPlugins/KeyBridgeAuth.bundle"
agent_plist="$stage/Library/LaunchAgents/com.keybridge.agent.plist"
daemon_plist="$stage/Library/LaunchDaemons/com.keybridge.daemon.plist"
run /bin/mkdir -p "${agent%/*}" "${daemon%/*}" "${migrator%/*}" "${plugin%/*}" "${agent_plist%/*}" "${daemon_plist%/*}"
run /bin/mkdir -p -m 0755 "$stage/Library/Application Support/KeyBridge"
run /usr/bin/ditto --noqtn --noacl --norsrc "$products/KeyBridgeAgent.app" "$agent"
run /usr/bin/ditto --noqtn --noacl --norsrc "$products/KeyBridgeAuth.bundle" "$plugin"
run /bin/chmod -R go-w "$agent" "$plugin"
run /usr/bin/install -m 0755 "$products/KeyBridgeDaemon" "$daemon"
run /usr/bin/install -m 0755 "$products/KeyBridgeMigrator" "$migrator"
run /usr/bin/install -m 0755 "$products/KeyBridgeAdmin" "$admin_tool"
run /usr/bin/install -m 0644 "$root/Packaging/com.keybridge.agent.plist" "$agent_plist"
run /usr/bin/install -m 0644 "$root/Packaging/com.keybridge.daemon.plist" "$daemon_plist"
run /usr/bin/plutil -lint -- "$agent_plist" "$daemon_plist" "$root/Packaging/components.plist" "$root/Packaging/requirements.plist"

sign_code() {
    local path=$1 id=$2 requirement
    requirement="identifier \"$id\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
    run /usr/bin/codesign --force --options runtime --timestamp --identifier "$id" --sign "$sign_app" "$path"
    run /usr/bin/codesign --verify --strict --deep -R "=$requirement" "$path"
}
if [[ -n $sign_app ]]; then
    sign_code "$agent" com.keybridge.agent
    sign_code "$daemon" com.keybridge.daemon
    sign_code "$migrator" com.keybridge.migrator
    sign_code "$admin_tool" com.keybridge.admin
    sign_code "$plugin" com.keybridge.authplugin
fi

version='<CFBundleShortVersionString>'
if ((!dry_run)); then
    /usr/bin/cmp -s "$root/Sources/KeyBridgeAgent/Resources/AppIcon.icns" "$agent/Contents/Resources/AppIcon.icns" ||
        fail '暂存的 Agent 图标缺失或与源文件不符'
    [[ $(/usr/bin/plutil -extract CFBundleIconFile raw -expect string -- "$agent/Contents/Info.plist") == AppIcon ]] ||
        fail 'Agent 的 CFBundleIconFile 未指向 AppIcon'
    for bundle in "$agent" "$plugin"; do
        /usr/bin/cmp -s "$root/Branding/KeyBridgeLogo.png" "$bundle/Contents/Resources/KeyBridgeLogo.png" ||
            fail "暂存的品牌 logo 缺失或与 Branding/KeyBridgeLogo.png 不符：${bundle##*/}"
    done
    version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw -expect string -n -- "$agent/Contents/Info.plist")
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '无效的包版本'
fi
for script in preinstall postinstall; do
    [[ -x "$root/Packaging/scripts/$script" ]] || fail "安装钩子不可执行：$script"
done
component="$work/KeyBridge-component.pkg"
distribution="$work/Distribution.xml"
archive="$work/KeyBridge-$version.pkg"
run /usr/bin/pkgbuild --root "$stage" --install-location / --ownership recommended \
    --identifier com.keybridge.pkg --version "$version" --component-plist "$root/Packaging/components.plist" \
    --scripts "$root/Packaging/scripts" "$component"
run /usr/bin/productbuild --synthesize --product "$root/Packaging/requirements.plist" --package "$component" "$distribution"
product_args=(--distribution "$distribution" --package-path "$work")
if [[ -n $sign_pkg ]]; then product_args+=(--sign "$sign_pkg" --timestamp); fi
run /usr/bin/productbuild "${product_args[@]}" "$archive"
if [[ -n $sign_pkg ]]; then run /usr/sbin/pkgutil --check-signature "$archive"; fi
final="$output/${archive##*/}"
[[ ! -e $final && ! -L $final ]] || fail "输出已存在：$final"
# 输出卷可能与暂存卷不同。先复制到输出卷的临时文件，再用硬链接独占发布。
run /usr/bin/perl -MFile::Temp=tempfile -MFile::Copy=copy -e '
    my ($fh, $path) = tempfile(".keybridge-pkg.XXXXXXXX", DIR => $ARGV[1], UNLINK => 1);
    binmode($fh) or die "cannot set package file mode: $!\n";
    copy($ARGV[0], $fh) && close($fh) or die "cannot copy package: $!\n";
    link($path, $ARGV[2]) or die "cannot publish package: $!\n";
' "$archive" "$output" "$final"
printf '%s\n' "输出：$final"
