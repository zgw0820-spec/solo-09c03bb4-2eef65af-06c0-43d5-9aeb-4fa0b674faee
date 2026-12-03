"""
audit_judge.py — “样例核查”判定引擎（纯函数，便于单元测试）。

判定输入是一个核查轮次（audit round）的样例清单，以及每个对照件任务回传的
原始结果（稳定版 + 该对照件在同一 Debian 12 工作器上的逐样例实跑记录）。

判定规则（对应值班员要求）:

  检出（detected）
      原版（稳定版）在同一条样例上符合预期，对照件进程“正常退出”（非超时）
      但结果不符预期 —— 即该告警边界的差异被这条样例抓到。
      每个对照件独立判定；某对照件一旦有检出证据即可先显示。

  漏检（missed）
      所选样例全部完成可比运行，且该对照件在所有样例上都符合预期。
      可比运行 = 稳定版与对照件均编译成功、所有样例都实际执行、无超时，
      并且稳定版在所有样例上都符合预期（否则样例本身没有可比参照）。

  无法判定（undetermined）
      样例未全部完成可比运行：原版不符预期、编译失败、样例执行超时、
      或任务尚未开始/仍在运行。没有检出证据时，必须等该对照件任务结束再判。

  pending（等待中）
      对照件任务尚未回传终态结果；若已有其它对照件检出，整体可先显示检出。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

CONTROL_STATUS_TEXT = {
    "detected": "已检出",
    "missed": "漏检",
    "undetermined": "无法判定",
    "pending": "等待运行结束",
}
OVERALL_STATUS_TEXT = {
    "detected": "已检出告警边界差异",
    "missed": "全部对照件漏检",
    "undetermined": "无法判定",
    "pending": "核查进行中",
}

EXCERPT_LINES = 10


def _excerpt(stdout: str, stderr: str, cap: int = EXCERPT_LINES) -> List[str]:
    """取程序输出中最能说明结论的行，便于页面展示“实测”差异。"""
    picked: List[str] = []
    for text in (stdout or "", stderr or ""):
        for line in text.splitlines():
            line = line.rstrip()
            if not line:
                continue
            if ("CHECK" in line or "SUMMARY" in line or "VERDICT" in line
                    or "invalid" in line or "missing" in line or "FATAL" in line
                    or "fatal" in line):
                if line not in picked:
                    picked.append(line)
            if len(picked) >= cap:
                return picked[:cap]
    if not picked:
        for text in (stdout or "", stderr or ""):
            for line in text.splitlines():
                if line.strip():
                    picked.append(line.rstrip())
                    break
    return picked[:cap]


def _sample_map(samples: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {str(s.get("id", "?")): s for s in samples or []}


def _expected_text(case: Dict[str, Any]) -> str:
    expect = case.get("expect") or {}
    parts = [f"退出码 {expect.get('rc', 0)}"]
    for needle in expect.get("stdout_contains", []) or []:
        parts.append(f"stdout 含 {needle!r}")
    for needle in expect.get("stderr_contains", []) or []:
        parts.append(f"stderr 含 {needle!r}")
    return "；".join(parts)


def _run_state(run: Optional[Dict[str, Any]]) -> str:
    if run is None:
        return "not_run"
    if run.get("skipped"):
        return "skipped"
    if run.get("timed_out"):
        return "timeout"
    if run.get("passed"):
        return "passed"
    # 负退出码表示被信号终止（崩溃/被杀），不是“正常退出”，不能作为检出证据
    rc = run.get("actual_rc")
    if isinstance(rc, int) and rc < 0:
        return "abnormal_exit"
    if run.get("mismatch_kind") == "rc":
        return "mismatch_rc"
    if run.get("mismatch_kind") == "output":
        return "mismatch_output"
    return "mismatch"


def _sample_diff(case: Dict[str, Any], baseline_run: Dict[str, Any],
                 control_run: Dict[str, Any]) -> Dict[str, Any]:
    """生成一条“检出样例”的预期 / 实测差异，供页面直接展示。"""
    expect = case.get("expect") or {}
    return {
        "sample_id": case.get("id", "?"),
        "sample_name": case.get("name", case.get("id", "?")),
        "expected": {
            "rc": expect.get("rc", 0),
            "stdout_contains": list(expect.get("stdout_contains", []) or []),
            "stderr_contains": list(expect.get("stderr_contains", []) or []),
            "text": _expected_text(case),
        },
        "baseline": {
            "rc": baseline_run.get("actual_rc"),
            "status": "符合预期",
            "stdout_excerpt": _excerpt(baseline_run.get("stdout", ""), baseline_run.get("stderr", "")),
        },
        "control": {
            "rc": control_run.get("actual_rc"),
            "timed_out": bool(control_run.get("timed_out")),
            "mismatch_kind": control_run.get("mismatch_kind"),
            "reasons": list(control_run.get("reasons", []) or []),
            "stdout_excerpt": _excerpt(control_run.get("stdout", ""), control_run.get("stderr", "")),
        },
        "summary": (
            f"原版通过该样例（rc={baseline_run.get('actual_rc')}），"
            f"对照件正常退出（rc={control_run.get('actual_rc')}）却不符合预期："
            + "；".join(control_run.get("reasons", []) or [])
        ),
    }


def judge_control(control: Dict[str, Any],
                  job: Optional[Dict[str, Any]],
                  samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    """判定单个对照件的结论。

    job 为审核轮次中该对照件对应的任务（含 status 与 result）。
    """
    meta = {
        "id": control.get("id", "?"),
        "label": control.get("label", control.get("id", "?")),
        "mutation": control.get("mutation", ""),
        "boundary_hint": control.get("boundary_hint", ""),
        "metric": control.get("metric", ""),
    }
    base = {
        **meta,
        "status": "pending",
        "status_text": CONTROL_STATUS_TEXT["pending"],
        "reasons": [],
        "evidence": None,
        "samples": [],
        "baseline_ok": None,
        "compile_ok": None,
    }
    if job is None or job.get("status") not in ("succeeded", "failed") or not job.get("result"):
        base["reasons"].append("对照件任务尚未回传终态结果")
        return base

    res = job.get("result") or {}
    baseline_block = res.get("baseline") or {}
    control_block = next((c for c in res.get("controls", []) or []
                          if c.get("id") == meta["id"]), None)

    baseline_compile = baseline_block.get("compile") or {}
    base["baseline_ok"] = bool(baseline_compile.get("ok"))
    base["compile_ok"] = bool((control_block or {}).get("compile", {}).get("ok"))

    if control_block is None:
        base["status"] = "undetermined"
        base["status_text"] = CONTROL_STATUS_TEXT["undetermined"]
        base["reasons"].append("工作器结果中缺少该对照件的执行记录")
        return base
    if not base["compile_ok"]:
        comp = control_block.get("compile") or {}
        err = (comp.get("stderr") or comp.get("stdout") or "").strip()
        base["status"] = "undetermined"
        base["status_text"] = CONTROL_STATUS_TEXT["undetermined"]
        base["reasons"].append(
            "对照件编译失败"
            + (f"（rc={comp.get('rc')}）：" + " / ".join(
                [ln for ln in err.splitlines() if ln.strip()][-3:]) if err else "")
        )
        return base
    if not base["baseline_ok"]:
        base["status"] = "undetermined"
        base["status_text"] = CONTROL_STATUS_TEXT["undetermined"]
        err = (baseline_compile.get("stderr") or baseline_compile.get("stdout") or "").strip()
        base["reasons"].append(
            "原版（稳定版）编译失败，样例没有可比参照"
            + (f"：{' / '.join([ln for ln in err.splitlines() if ln.strip()][-3:])}" if err else "")
        )
        return base

    base_runs = _sample_map(baseline_block.get("samples") or [])
    ctrl_runs = _sample_map(control_block.get("samples") or [])

    evidence: Optional[Dict[str, Any]] = None
    not_comparable: List[str] = []
    detected_count = 0
    matched_count = 0

    for case in samples:
        cid = str(case.get("id", "?"))
        b_run = base_runs.get(cid)
        c_run = ctrl_runs.get(cid)
        b_state = _run_state(b_run)
        c_state = _run_state(c_run)

        entry = {
            "sample_id": cid,
            "sample_name": case.get("name", cid),
            "baseline": {
                "state": b_state,
                "ok": b_state == "passed",
                "rc": (b_run or {}).get("actual_rc"),
                "reasons": list((b_run or {}).get("reasons", []) or []),
            },
            "control": {
                "state": c_state,
                "ok": c_state == "passed",
                "rc": (c_run or {}).get("actual_rc"),
                "timed_out": bool((c_run or {}).get("timed_out")),
                "reasons": list((c_run or {}).get("reasons", []) or []),
            },
        }
        base["samples"].append(entry)

        if b_state != "passed":
            if b_state == "skipped":
                not_comparable.append(f"样例 {cid}：稳定版样例未执行")
            elif b_state == "timeout":
                not_comparable.append(f"样例 {cid}：原版执行超时")
            elif b_state == "not_run":
                not_comparable.append(f"样例 {cid}：原版缺少执行记录")
            elif b_state == "abnormal_exit":
                not_comparable.append(
                    f"样例 {cid}：原版异常退出（被信号终止，rc={(b_run or {}).get('actual_rc')}）"
                )
            else:
                not_comparable.append(
                    f"样例 {cid}：原版不符预期（" + "；".join(
                        (b_run or {}).get("reasons", []) or []) + "）"
                )
            continue

        if c_state in ("passed",):
            matched_count += 1
            continue

        if c_state in ("skipped", "not_run", "timeout"):
            if c_state == "timeout":
                not_comparable.append(f"样例 {cid}：对照件执行超时，不能作为检出证据")
            else:
                not_comparable.append(f"样例 {cid}：对照件样例未执行")
            continue
        if c_state == "abnormal_exit":
            not_comparable.append(
                f"样例 {cid}：对照件异常退出（被信号终止，rc={(c_run or {}).get('actual_rc')}），"
                "不是正常退出，不能作为检出证据"
            )
            continue

        # 原版通过 + 对照件正常退出但不符预期 = 检出证据
        detected_count += 1
        if evidence is None:
            evidence = _sample_diff(case, b_run or {}, c_run or {})

    base["detected_samples"] = detected_count
    base["matched_samples"] = matched_count

    if evidence is not None:
        base["status"] = "detected"
        base["status_text"] = CONTROL_STATUS_TEXT["detected"]
        base["evidence"] = evidence
        base["reasons"].append(
            f"样例 {evidence['sample_id']} 抓到该告警边界差异"
        )
    elif not_comparable:
        base["status"] = "undetermined"
        base["status_text"] = CONTROL_STATUS_TEXT["undetermined"]
        base["reasons"].extend(not_comparable)
    else:
        base["status"] = "missed"
        base["status_text"] = CONTROL_STATUS_TEXT["missed"]
        base["reasons"].append(
            f"所选 {len(samples)} 条样例全部完成可比运行，对照件在所有样例上都符合预期"
            "（未触及该告警边界）"
        )
    return base


def judge_audit(samples: List[Dict[str, Any]],
                controls_meta: List[Dict[str, Any]],
                jobs_by_control: Dict[str, Optional[Dict[str, Any]]]) -> Dict[str, Any]:
    """汇总整个核查轮次：各对照件结论 + 整体结论。"""
    control_conclusions = [
        judge_control(c, jobs_by_control.get(c.get("id", "")), samples)
        for c in controls_meta
    ]
    overall = "pending"
    if any(c["status"] == "detected" for c in control_conclusions):
        overall = "detected"
    elif all(c["status"] == "missed" for c in control_conclusions):
        overall = "missed"
    elif all(c["status"] in ("missed", "undetermined") for c in control_conclusions):
        overall = "undetermined"

    reasons: List[str] = []
    if overall == "pending":
        reasons.append("至少一个对照件尚未回传终态结果；没有检出证据时需等该项运行结束再判")
    if overall == "undetermined":
        for c in control_conclusions:
            if c["status"] == "undetermined":
                reasons.append(f"{c['label']}：无法判定")
    if overall == "missed":
        reasons.append("所选样例全部完成可比运行，但两个对照件都未出现不符预期，判定漏检")

    detected = next((c["evidence"] for c in control_conclusions
                     if c["status"] == "detected" and c.get("evidence")), None)

    return {
        "status": overall,
        "status_text": OVERALL_STATUS_TEXT[overall],
        "controls": control_conclusions,
        "detected": detected,
        "reasons": reasons,
        "sample_count": len(samples),
        "controls_total": len(control_conclusions),
        "controls_detected": sum(1 for c in control_conclusions if c["status"] == "detected"),
        "controls_missed": sum(1 for c in control_conclusions if c["status"] == "missed"),
        "controls_undetermined": sum(1 for c in control_conclusions if c["status"] == "undetermined"),
        "controls_pending": sum(1 for c in control_conclusions if c["status"] == "pending"),
    }


def audit_status(jobs_terminal: bool, conclusions: Dict[str, Any]) -> str:
    """轮次级状态：任务未全终态且暂无检出 → running；否则 done。"""
    if conclusions["status"] == "detected":
        return "done"   # 已检出即可先给结论，其余对照件继续跑
    if jobs_terminal:
        return "done"
    return "running"
