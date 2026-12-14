# 由 build.sh 使用：只在经过身份校验的私有目录内执行递归清理。
workspace_identity() { /usr/bin/stat -f '%d:%i:%u:%Lp' "$1"; }

create_workspace() {
    local parent=$1 metadata
    [[ $parent == /* && -d $parent && ! -L $parent ]] || return 1
    metadata=$(workspace_identity "$parent") || return 1
    [[ $metadata == *":$EUID:700" ]] || return 1
    work=$(/usr/bin/mktemp -d "$parent/keybridge-build.XXXXXXXX") || return 1
    work_identity=$(workspace_identity "$work") || return 1
    [[ $work_identity == *":$EUID:700" ]] || return 1
    printf '暂存目录：%s（设备:inode:属主:权限 %s）\n' "$work" "$work_identity" >&2
}

cleanup_workspace() (
    # 先进入目录，再比对 . 的身份；后续删除相对于固定工作目录，不重新解析外部路径。
    local path=$1 expected=$2
    if [[ -L $path ]] || ! cd -P -- "$path" || [[ $(workspace_identity .) != "$expected" ]]; then
        printf '暂存目录身份已变化，跳过清理：%s\n' "$path" >&2
        return 1
    fi
    /usr/bin/find -P -x . -depth -mindepth 1 -delete || return 1
    cd -P -- "${path%/*}" || return 1
    if [[ ! -L ${path##*/} && $(workspace_identity "./${path##*/}") == "$expected" ]]; then
        /bin/rmdir -- "./${path##*/}"
    fi
)
