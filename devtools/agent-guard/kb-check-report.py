#!/usr/bin/env python3
"""校验 worker 交付报告 .kb-evidence/report.json 与运行证据是否一致。

用法：在 worktree 根目录运行 devtools/agent-guard/kb-check-report.py [report.json]
PASS 才算交付；任何一项不满足都会列出原因并以 1 退出。
"""
import json
import subprocess
import sys
from pathlib import Path

REQUIRED = {"agent": str, "status": str, "branch": str, "head": str, "evidence": str,
            "summary": str, "api_summary": str, "open_questions": list}


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True).stdout.strip()


def main():
    root = Path(git("rev-parse", "--show-toplevel"))
    report_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / ".kb-evidence" / "report.json"
    errs = []
    try:
        r = json.loads(report_path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: 无法读取 {report_path}: {e}")
        return 1
    for k, t in REQUIRED.items():
        if not isinstance(r.get(k), t):
            errs.append(f"字段 {k} 缺失或类型不是 {t.__name__}")
    if errs:
        print("FAIL:\n  " + "\n  ".join(errs))
        return 1
    status = r["status"]
    if status not in ("DONE", "BLOCKED"):
        errs.append("status 只能是 DONE 或 BLOCKED")
    agent_cfg = git("config", "--get", "kb.agent")
    if agent_cfg and r["agent"] != agent_cfg:
        errs.append(f"agent={r['agent']} 与工作区配置 kb.agent={agent_cfg} 不一致")
    head = git("rev-parse", "HEAD")
    if r["head"] != head:
        errs.append(f"head={r['head'][:7]} 不是当前 HEAD {head[:7]}（提交后需重新运行 kb-verify.sh 并更新报告）")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if r["branch"] != branch:
        errs.append(f"branch={r['branch']} 不是当前分支 {branch}")
    if git("status", "--porcelain", "--untracked-files=all", "--", "Sources", "Tests", "Package.swift",
           "project.yml", "Packaging", "Profiles", "devtools"):
        errs.append("工作区存在未提交改动")
    if status == "BLOCKED" and not r["open_questions"]:
        errs.append("BLOCKED 必须在 open_questions 中写明阻塞原因")
    if status == "DONE":
        ev = Path(r["evidence"])
        ev = ev if ev.is_absolute() else root / ev
        if not ev.exists():
            errs.append(f"证据文件不存在: {ev}")
        else:
            v = json.loads(ev.read_text(encoding="utf-8"))
            if v.get("head") != head:
                errs.append("证据中的 head 与当前 HEAD 不一致（证据过期）")
            if v.get("overall_exit") != 0:
                failed = [s["name"] for s in v.get("steps", []) if s["required"] and s["exit"] != 0]
                errs.append(f"kb-verify 未通过：{failed}")
            if v.get("tests", {}).get("executed", 0) == 0:
                errs.append("证据显示没有执行任何测试")
        if not r["summary"].strip():
            errs.append("summary 为空")
    if errs:
        print("FAIL:\n  " + "\n  ".join(errs))
        return 1
    print(f"PASS: agent={r['agent']} status={status} head={head[:7]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
