#!/usr/bin/env python3
"""静态/dry-run 验收与临时文件夹具；不执行安装钩子，也不写真实 AuthDB。"""
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / 'Packaging'


def run(*args, ok=True, env=None):
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True, timeout=30)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f'{args[0]} exited {result.returncode}: {result.stdout}{result.stderr}')
    return result.stdout


def check_static():
    profiles = sorted((ROOT / 'Profiles').glob('*.mobileconfig'))
    print(run('/usr/bin/plutil', '-lint', '--', *profiles, *sorted(PACK.glob('*.plist'))), end='')
    for shell in sorted([*PACK.glob('*.sh'), *(PACK / 'scripts').iterdir()]):
        run('/bin/bash', '-n', shell)
    print('PASS: bash -n（逐个文件）')
    client = plistlib.loads((ROOT / 'Profiles/com.keybridge.client.example.mobileconfig').read_bytes())
    groups = client['PayloadContent'][0]['PayloadContent']['com.keybridge.client']['Forced']
    common, security = (group['mcx_preference_settings'] for group in groups)
    assert common['ldapsPort'] == 636 and common['allowManualSync'] is False
    assert common['passwordExpiryWarningDays'] == [14, 7, 3] and common['kdcOverrides'] == []
    assert not common.keys() & security.keys()
    assert security['allowJITAdminElevation'] is False
    assert security == dict(allowJITAdminElevation=False, adminGroups=[], blockedGroups=[], deniedNames=[], authDBRepairEnabled=False, allowKeychainReset=False,
                            emergencyEscapeEnabled=False, emergencyEscapeAccounts=[])
    print('PASS: 通用与扩展 MDM 策略组、最小权限默认值')
    deployment = plistlib.loads((ROOT / 'Profiles/com.keybridge.pppc.example.mobileconfig').read_bytes())
    pppc, services = deployment['PayloadContent']
    assert {item['Identifier'] for item in pppc['Services']['SystemPolicyAllFiles']} == {
        'com.keybridge.agent', '/Library/PrivilegedHelperTools/com.keybridge.daemon', '/usr/local/bin/keybridge-migrate'
    }
    for item in pppc['Services']['SystemPolicyAllFiles']:
        assert item['Authorization'] == 'Deny' and 'HX9QCZ9RCK' in item['CodeRequirement']
        run('/usr/bin/csreq', '-r=' + item['CodeRequirement'], '-t')
    assert services['PayloadType'] == 'com.apple.servicemanagement'
    assert services['Rules'] == [{'RuleType': 'TeamIdentifier', 'RuleValue': 'HX9QCZ9RCK'}]
    print('PASS: PPPC 代码签名要求语法与后台服务精确 Schema')
    daemon = plistlib.loads((PACK / 'com.keybridge.daemon.plist').read_bytes())
    # AuthDB 看门狗须在登录窗口阶段就运行：OTA 重置规则后首次登录前即可自愈，不能等用户会话里的 Agent 按需拉起。
    assert daemon['RunAtLoad'] is True and daemon['KeepAlive'] == {'SuccessfulExit': False}
    assert daemon['MachServices'] == {'com.keybridge.daemon.xpc': True} and daemon['UserName'] == 'root'
    print('PASS: 守护进程开机即启动并在异常退出后拉起')
    # SFAuthorizationPluginView 初始化会加载插件包的主 nib，缺失时返回 nil，旧密码界面会让 SecurityAgentHelper 崩溃或无法弹出。
    spec = (ROOT / 'project.yml').read_text()
    plugin = spec[spec.index('  KeyBridgeAuthPlugin:'):]
    nib = re.search(r'INFOPLIST_KEY_NSMainNibFile: (\S+)', plugin)
    assert nib and (ROOT / 'Sources/KeyBridgeAuthPlugin/Resources' / (nib.group(1) + '.xib')).is_file()
    print('PASS: 授权插件声明并携带主 nib')
    # 菜单栏、凭据窗口和登录窗口旧密码界面都显示品牌 logo，两个目标都要把它打进包。
    agent = spec[spec.index('  KeyBridgeAgent:'):spec.index('  KeyBridgeDaemon:')]
    assert 'path: Branding/KeyBridgeLogo.png' in agent and 'path: Branding/KeyBridgeLogo.png' in plugin
    assert (ROOT / 'Branding/KeyBridgeLogo.png').is_file()
    print('PASS: Agent 和授权插件都携带品牌 logo')


def check_plans(temp):
    build = PACK / 'build.sh'
    output = temp / 'no output created'
    plan = run(build, '--dry-run')
    for scheme in ['KeyBridgeAgent', 'KeyBridgeDaemon', 'KeyBridgeMigrator', 'KeyBridgeAuthPlugin']:
        assert '-scheme ' + scheme + ' -configuration Release' in plan
    for tool in ['xcodegen', 'pkgbuild', 'productbuild']:
        assert tool in plan
    health_dir = '/Library/Application Support/KeyBridge'
    assert any(args[:4] == ['/bin/mkdir', '-p', '-m', '0755'] and args[4:] == ['<macOS-user-temp>/keybridge-build.<temp>/root' + health_dir]
               for args in (shlex.split(line) for line in plan.splitlines() if '/bin/mkdir' in line))
    scripts = PACK / 'scripts'
    assert run('/bin/bash', '-eu', '-c', 'source "$1"; printf %s "$health_dir"', 'fixture', scripts / 'payload-paths.sh') == health_dir
    for hook in ('preinstall', 'postinstall'):
        text = (scripts / hook).read_text()
        assert '"$health_dir"; do' in text and 'check_path d "$path"' in text
    post = (scripts / 'postinstall').read_text().splitlines()
    for operation in ('chown -h root:wheel', 'chmod 0755'):
        assert any(line.startswith(operation + ' ') and '"$health_dir"' in line for line in post)
    unsigned = run(build, '--dry-run', '--unsigned', '--output', output)
    assert 'codesign' not in unsigned
    identities = ('--sign-app', 'Developer ID Application: Example (HX9QCZ9RCK)',
                  '--sign-pkg', 'Developer ID Installer: Example (HX9QCZ9RCK)')
    signed = run(build, '--dry-run', *identities, '--output', output)
    assert signed.count('codesign --force') == 5 and signed.count('-R =identifier') == 5 and '--check-signature' in signed
    run(build, '--dry-run', '--unsigned', *identities, ok=False)
    run(build, '--dry-run', '--sign-app', ok=False)
    assert not output.exists()
    # 仓库或输出目录含中文、全角字符时，命令预览仍须是合法 UTF-8，且 eval 后还原原路径。
    wide = temp / '输出｜目录 含空格'
    utf8 = dict(os.environ, LC_ALL='en_US.UTF-8')
    preview = run(build, '--dry-run', '--unsigned', '--output', wide, env=utf8)
    line = next(line for line in preview.splitlines() if line.lstrip().startswith('/usr/bin/perl '))
    words = run('/bin/bash', '-c', 'eval "set -- $1"; printf "%s\\0" "$@"', 'fixture', line, env=utf8).split('\0')
    assert str(wide) in words
    assert not wide.exists()
    recovery = PACK / 'emergency-recovery.sh'
    preview = run(recovery)
    assert preview == run(recovery, '--dry-run')
    assert 'DRY RUN' in preview and '/private/var/backups/KeyBridgeAuthDB' in preview
    assert 'KeyBridgeAuth:login' in preview and 'KeyBridgeAuth:apply,privileged' in preview
    run(recovery, '--other', ok=False)
    print('PASS: 构建和回退 dry-run；无产物、无系统写入')


def check_workspace(temp):
    # 只调用暂存工具并操作 TemporaryDirectory 下的夹具；不运行实际构建。
    run('/bin/bash', '-eu', '-c', r'''
        unset CDPATH
        source "$1"
        parent="$2/private workspace parent"
        mkdir -m 700 "$parent"
        mkdir "$2/keep"
        touch "$2/keep/marker"
        create_workspace "$parent"
        mkdir "$work/nested"
        ln -s "$2/keep" "$work/nested/symlink"
        cleanup_workspace "$work" "$work_identity"
        [[ ! -e $work && -f "$2/keep/marker" ]]

        create_workspace "$parent"
        mv "$work" "$work.original"
        ln -s "$2/keep" "$work"
        if cleanup_workspace "$work" "$work_identity"; then exit 1; fi
        [[ -L $work && -f "$2/keep/marker" ]]
        unlink "$work"
        mkdir -m 700 "$work"
        touch "$work/marker"
        if cleanup_workspace "$work" "$work_identity"; then exit 1; fi
        [[ -f "$work/marker" && -d "$work.original" ]]
    ''', 'fixture', PACK / 'build-workspace.sh', temp)
    print('PASS: 私有暂存目录清理；不跟随链接，身份变化时拒绝清理')


def check_health(temp):
    file = temp / 'health test.json'
    original = dict(schemaVersion=1, clientVersion='0.1.0', updatedAt='2026-01-01T12:00:00Z',
                    kerberosStatus='healthy', authDBStatus='healthy', networkMode='online', recentErrorCodes=[],
                    passwordDaysRemaining=7, lastSyncAt='2026-01-01T11:00:00Z', lastSyncOutcome='success',
                    extra='private\n</result>')
    unknown = '<result>UNKNOWN|days=unknown|authdb=unknown|sync=unknown</result>\n'

    def collect(path=file):
        return run(PACK / 'mdm-extension-attribute.sh', env={**os.environ, 'KEYBRIDGE_HEALTH_FILE': str(path)})

    assert collect() == unknown  # missing
    file.write_text('{broken')
    assert collect() == unknown
    file.write_text(' ' * 8193)
    assert collect() == unknown
    for invalid in [dict(networkMode='online\n'), dict(lastSyncAt='2026-02-30T11:00:00Z'),
                    dict(passwordDaysRemaining='7'), dict(recentErrorCodes=['unlisted'])]:
        file.write_text(json.dumps(original | invalid))
        assert collect() == unknown
    file.write_text(json.dumps(original | dict(authDBStatus='drifted')))
    assert collect() == '<result>DEGRADED|days=7|authdb=drifted|sync=2026-01-01T11:00:00Z</result>\n'
    file.write_text(json.dumps(original))
    assert collect() == '<result>OK|days=7|authdb=healthy|sync=2026-01-01T11:00:00Z</result>\n'
    for days, status in [(0, 'DEGRADED'), (1, 'OK')]:
        file.write_text(json.dumps(original | dict(passwordDaysRemaining=days)))
        assert collect() == f'<result>{status}|days={days}|authdb=healthy|sync=2026-01-01T11:00:00Z</result>\n'
    for code in ['fileVaultVerificationFailed', 'fileVaultRefreshFailed', 'keychainNotUpdated']:
        file.write_text(json.dumps(original | dict(recentErrorCodes=[code], lastSyncOutcome='degraded')))
        assert collect() == '<result>DEGRADED|days=7|authdb=healthy|sync=2026-01-01T11:00:00Z</result>\n'
    alias = temp / 'alias'
    alias.symlink_to(file)
    assert collect(alias) == unknown
    fifo = temp / 'fifo'
    os.mkfifo(fifo)
    assert collect(fifo) == unknown
    print('PASS: 健康采集（正常、降级、缺失、损坏、超限、注入、符号链接及 FIFO）')


def check_recovery_files(temp):
    def fixture(name, obj):
        path = temp / name
        path.write_bytes(plistlib.dumps(obj))
        return path

    def rule(*args, ok=True):
        return run('/usr/bin/osascript', '-l', 'JavaScript', PACK / 'authdb-recovery.js', *args, ok=ok)

    native = ['builtin:policy-banner', 'loginwindow:login', 'builtin:authenticate,privileged', 'Other:keep']
    base = {'class': 'evaluate-mechanisms', 'mechanisms': native, 'modified': 1.0, 'shared': True,
            'nested': {'preserved': b'\x01\x02'}}
    login, apply = 'KeyBridgeAuth:login', 'KeyBridgeAuth:apply,privileged'
    before = fixture('before.plist', base | {'mechanisms': native[:2] + [login, apply] + native[2:]})
    target = temp / 'target.plist'
    for i, chain in enumerate([[login] + native, native + [apply], [apply, login] + native + [login, apply]]):
        residual = fixture(f'residual{i}.plist', base | {'mechanisms': chain})
        assert rule('prepare', residual, target).strip() == 'remove'
        assert plistlib.loads(target.read_bytes()) == base
        rule('validate-target', target, residual)
        rule('verify', residual, target, ok=False)
    assert rule('prepare', before, target).strip() == 'remove'
    assert plistlib.loads(target.read_bytes()) == base
    run('/usr/bin/plutil', '-lint', '--', target)
    rule('validate-target', target, before)
    snap_data = base | {'modified': 2.0}
    snapshot = fixture('snapshot.plist', snap_data)
    candidate = temp / 'candidate.plist'
    bad_snapshot = fixture('not-equivalent.plist', base | {'shared': False})
    assert rule('select-snapshot', target, bad_snapshot, candidate).strip() == 'skip'
    assert not candidate.exists()
    assert rule('select-snapshot', target, snapshot, candidate).strip() == 'selected'
    assert plistlib.loads(candidate.read_bytes()) == snap_data and plistlib.loads(target.read_bytes()) == base
    # 写入失败不得伪装成跳过或选中快照。
    rule('select-snapshot', target, snapshot, temp / 'missing-parent' / 'candidate.plist', ok=False)
    run('/usr/bin/plutil', '-lint', '--', candidate)
    rule('validate-target', candidate, before)
    rule('verify', fixture('readback.plist', base | {'modified': 3.0}), candidate)
    rule('unchanged', before, before)
    assert rule('prepare', snapshot, target).strip() == 'unchanged'
    rule('validate-target', bad_snapshot, before, ok=False)
    rule('validate-target', before, before, ok=False)
    rule('verify', bad_snapshot, target, ok=False)
    rule('unchanged', before, target, ok=False)
    for i, changes in enumerate([
        {'class': 'allow'}, {'mechanisms': []}, {'mechanisms': 'not-an-array'},
        {'mechanisms': native + ['KeyBridgeAuth:login,privileged']}, {'mechanisms': native[2:]},
        {'mechanisms': native + [False]}, {'mechanisms': native + ['KeyBridgeAuth:apply']},
        {'mechanisms': native + [apply + ',privileged']}, {'mechanisms': native + ['keybridgeauth:login']},
        {'mechanisms': native + [login, apply, 'KeyBridgeAuth:other']},
        {'mechanisms': native[::-1]}, {'mechanisms': native[:2]},
        {'mechanisms': native + ['loginwindow:login,privileged']},
        {'mechanisms': native + ['builtin:authenticate']}, {'mechanisms': native + ['builtin:authenticate,other']},
    ]):
        unsafe = fixture(f'unsafe{i}.plist', base | changes)
        rule('prepare', unsafe, target, ok=False)
        rule('validate-target', unsafe, before, ok=False)
    print('PASS: 回退规则夹具（双机制、残留项、快照、最终目标和原生双锚点保护）')


if __name__ == '__main__':
    check_static()
    with tempfile.TemporaryDirectory(prefix='keybridge-check-') as directory:
        check_plans(Path(directory))
        check_workspace(Path(directory))
        check_health(Path(directory))
        check_recovery_files(Path(directory))
