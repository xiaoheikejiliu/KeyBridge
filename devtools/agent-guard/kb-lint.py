#!/usr/bin/env python3
"""KeyBridge 确定性安全 lint（只扫描 Sources/，不扫描 Tests/）。

用法：kb-lint.py --all | --staged | <文件...>
豁免：在同一行或上一行写 `kb-allow: <规则ID> <理由>`（理由必填）。
"""
import re
import subprocess
import sys
from pathlib import Path

SECRET_WORD = r"\b(?:old|new|current)?_?(?:[Pp]assword|[Pp]asswd|[Pp]assphrase|[Pp]wd|[Ss]ecret)\b"
SECRET_WORD_CI = r"(?i:\b(?:old|new|current)?_?(?:password|passwd|passphrase|pwd|secret)\b)"

RULES = [
    ("SECRET-LOG",
     re.compile(r"(?:\blog(?:ger)?\b|\bos_log\b|\bNSLog\b|\bprint\b|\bdebugPrint\b|\bdump\b|\.(?:debug|info|notice|error|fault|warning|trace|critical)\s*\().*\\\([^)]*" + SECRET_WORD),
     "日志/打印插值中出现口令变量"),
    ("SECRET-ENV",
     re.compile(r"(?:environment\s*\[\s*\"[^\"]*|setenv\s*\(\s*\"[^\"]*)(?i:pass|secret|token)"),
     "口令/密钥经环境变量传递"),
    ("SECRET-ARGS",
     re.compile(r"\barguments\b.*" + SECRET_WORD_CI),
     "口令出现在子进程参数中"),
    ("SECRET-PREFS",
     re.compile(r"(?:UserDefaults|CFPreferencesSet\w*|\.set\s*\().*" + SECRET_WORD_CI),
     "口令写入偏好设置/plist"),
    ("PROCESS",
     re.compile(r"\bProcess\s*\(|\bNSTask\b|\bposix_spawn\w*\s*\(|(?<![\w.])system\s*\(|\bpopen\s*\("),
     "子进程调用只允许出现在文件名含 CommandRunner 的文件中"),
    ("LDAP-PLAINTEXT",
     re.compile(r"\"ldap://|:389\b"),
     "禁止明文 LDAP（389）"),
    ("INSECURE-BYPASS",
     re.compile(r"(?i)(?:skip|disable|bypass|allowunsigned|insecure)\w*(?:signature|codesign|verification|requirement|tls|cert)"),
     "疑似关闭签名/证书校验的开关"),
]
ALLOW = re.compile(r"kb-allow:\s*([A-Z-]+)\s+\S+")
EXTS = {".swift", ".c", ".h", ".m"}


def target_files(argv):
    if not argv or argv[0] == "--all":
        return [p for p in Path("Sources").rglob("*") if p.suffix in EXTS]
    if argv[0] == "--staged":
        out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                             capture_output=True, text=True, check=True).stdout.split()
        return [Path(f) for f in out if f.startswith("Sources/") and Path(f).suffix in EXTS]
    return [Path(a) for a in argv]


def allowed(lines, i, rule):
    for j in (i, i - 1):
        if j >= 0:
            m = ALLOW.search(lines[j])
            if m and m.group(1) == rule:
                return True
    return False


def main():
    problems = []
    for path in target_files(sys.argv[1:]):
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for i, line in enumerate(lines):
            code = line.split("//", 1)[0] if not line.lstrip().startswith("#") else line
            for rid, rx, msg in RULES:
                if rid == "PROCESS" and "CommandRunner" in path.name:
                    continue
                if rx.search(code) and not allowed(lines, i, rid):
                    problems.append(f"{path}:{i + 1}: [{rid}] {msg}\n    {line.strip()}")
    if problems:
        print("\n".join(problems))
        print(f"\nkb-lint：{len(problems)} 处问题。请修复；确属误报时在该行写 `// kb-allow: <规则ID> <理由>`。")
        return 1
    print("kb-lint：通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
