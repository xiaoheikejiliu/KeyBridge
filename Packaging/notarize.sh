#!/bin/bash
# 把 build.sh 生成的签名安装包送去 Apple 公证并装订。
# 口令不进命令行参数：首次运行时由 notarytool 自己提示输入，存进登录钥匙串，之后只按配置名读取。
set -euo pipefail
unset CDPATH

team=HX9QCZ9RCK
fail() { printf 'notarize: %s\n' "$*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }
usage() {
    printf '%s\n' '用法：Packaging/notarize.sh [--check-only] [--profile <名称>] [--release <tag>] [--repo <owner/name>] [<pkg>]' \
        '' \
        '  <pkg>            要公证的安装包；省略时取 .build/packaging/ 下唯一的 KeyBridge-*.pkg' \
        '  --check-only     只做本地签名预检，不联系 Apple' \
        '  --profile        钥匙串里保存公证凭据的配置名，默认 keybridge-notary' \
        '  --release <tag>  装订后把 pkg 和 .sha256 覆盖上传到这个 GitHub Release（需要已登录 gh）' \
        '  --repo           上传到的仓库，默认取当前目录的 git 远端' \
        '' \
        "首次运行会问开发者账号的 Apple ID（团队 $team），再由 notarytool 提示输入 App 专用密码；" \
        'App 专用密码在 https://account.apple.com 的「登录与安全 › App 专用密码」里生成。'
}

root=$(cd -- "$(/usr/bin/dirname -- "$0")/.." && pwd -P)
profile=keybridge-notary check_only=0 release='' repo='' pkg=''
while (($#)); do
    case "$1" in
        --check-only) check_only=1; shift ;;
        --profile|--release|--repo)
            (($# >= 2)) && [[ -n $2 && $2 != --* ]] || fail "$1 需要参数"
            case "$1" in
                --profile) profile=$2 ;;
                --release) release=$2 ;;
                --repo) repo=$2 ;;
            esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --*) fail "未知参数：$1" ;;
        *) [[ -z $pkg ]] || fail "只能指定一个安装包"; pkg=$1; shift ;;
    esac
done

if [[ -z $pkg ]]; then
    found=()
    for candidate in "$root"/.build/packaging/KeyBridge-*.pkg; do
        [[ -f $candidate ]] && found+=("$candidate")
    done
    ((${#found[@]} == 1)) || fail "在 .build/packaging/ 下找到 ${#found[@]} 个 KeyBridge-*.pkg，请直接指定一个"
    pkg=${found[0]}
fi
[[ -f $pkg && ! -L $pkg ]] || fail "不是普通文件：$pkg"
pkg=$(cd -- "$(/usr/bin/dirname -- "$pkg")" && pwd -P)/$(/usr/bin/basename -- "$pkg")
work=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/keybridge-notarize.XXXXXX")
trap '/bin/rm -rf -- "$work"' EXIT

step "预检签名：$pkg"
signature=$(/usr/sbin/pkgutil --check-signature "$pkg" 2>&1) || fail "安装包没有有效签名：$signature"
[[ $signature == *'Developer ID Installer:'*"($team)"* ]] || fail "安装包不是用团队 $team 的 Developer ID Installer 证书签的"
[[ $signature == *'trusted timestamp'* ]] || fail '安装包签名没有可信时间戳，公证会被拒'
/usr/sbin/pkgutil --expand-full "$pkg" "$work/expanded" >/dev/null || fail '无法展开安装包'
count=0
while IFS= read -r -d '' file; do
    case $(/usr/bin/file -b -- "$file") in Mach-O*) ;; *) continue ;; esac
    rel=${file#"$work/expanded/"}
    /usr/bin/codesign --verify --strict -- "$file" 2>/dev/null || fail "签名校验失败：$rel"
    info=$(/usr/bin/codesign -d --verbose=2 -- "$file" 2>&1)
    [[ $info == *"TeamIdentifier=$team"* ]] || fail "不是团队 $team 签的：$rel"
    [[ $info == *'(runtime)'* ]] || fail "没有开启强化运行时（hardened runtime）：$rel"
    [[ $info == *'Timestamp='* ]] || fail "签名没有可信时间戳：$rel"
    printf '  OK  %s\n' "$rel"
    count=$((count + 1))
done < <(/usr/bin/find "$work/expanded" -type f -print0)
((count > 0)) || fail '安装包里没有找到可执行文件，产物不完整'
printf '%s 个可执行文件都满足公证要求（团队签名、强化运行时、时间戳）。\n' "$count"
((check_only == 0)) || exit 0

step "检查钥匙串里的公证凭据：$profile"
if ! history=$(/usr/bin/xcrun notarytool history --keychain-profile "$profile" 2>&1); then
    [[ $history == *'No Keychain password item found'* ]] || fail "读取公证凭据失败：$history"
    [[ -t 0 ]] || fail "钥匙串里还没有配置 $profile；请在终端里交互运行本脚本一次"
    printf '首次使用，需要保存公证凭据（只存进本机登录钥匙串）。\n'
    read -r -p "开发者账号的 Apple ID（邮箱）：" apple_id
    [[ $apple_id == *@* ]] || fail 'Apple ID 应是邮箱地址'
    printf '接下来 notarytool 会提示输入 App 专用密码（输入时不显示）。\n'
    /usr/bin/xcrun notarytool store-credentials "$profile" --apple-id "$apple_id" --team-id "$team" --validate \
        || fail '凭据没有通过 Apple 校验：检查 Apple ID、App 专用密码，以及该账号是否在团队里'
fi

step '提交公证并等待结果（通常几分钟）'
/usr/bin/xcrun notarytool submit "$pkg" --keychain-profile "$profile" --wait --output-format json >"$work/submit.json" \
    || true
id=$(/usr/bin/plutil -extract id raw -o - "$work/submit.json" 2>/dev/null) || fail "提交失败：$(/bin/cat "$work/submit.json")"
status=$(/usr/bin/plutil -extract status raw -o - "$work/submit.json" 2>/dev/null || printf 'unknown')
printf '提交编号：%s，结果：%s\n' "$id" "$status"
if [[ $status != Accepted ]]; then
    /usr/bin/xcrun notarytool log "$id" --keychain-profile "$profile" "$work/log.json" >/dev/null 2>&1 \
        && /bin/cat "$work/log.json"
    fail "公证没有通过（$status）；上面是 Apple 返回的问题清单"
fi

step '装订公证票据'
/usr/bin/xcrun stapler staple "$pkg"
/usr/bin/xcrun stapler validate "$pkg"
assessment=$(/usr/sbin/spctl --assess -vv --type install -- "$pkg" 2>&1) || fail "Gatekeeper 仍然拒绝：$assessment"
[[ $assessment == *'Notarized Developer ID'* ]] || fail "Gatekeeper 没有识别为已公证：$assessment"
printf '%s\n' "$assessment"

(cd -- "$(/usr/bin/dirname -- "$pkg")" && /usr/bin/shasum -a 256 -- "$(/usr/bin/basename -- "$pkg")" >"$pkg.sha256")
printf '\n已公证并装订：%s\nsha256：%s\n' "$pkg" "$(/usr/bin/cut -d' ' -f1 "$pkg.sha256")"

if [[ -n $release ]]; then
    step "覆盖上传到 GitHub Release $release"
    if [[ -n $repo ]]; then
        gh release upload "$release" "$pkg" "$pkg.sha256" --clobber -R "$repo"
    else
        (cd -- "$root" && gh release upload "$release" "$pkg" "$pkg.sha256" --clobber)
    fi
    printf '已上传。\n'
fi
