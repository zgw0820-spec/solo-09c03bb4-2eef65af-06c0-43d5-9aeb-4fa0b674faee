#!/usr/bin/env python3
"""
audit.py — “样例核查”执行引擎（运行在 Debian 12 工作器容器内）。

一次核查任务在同一台 Debian 12 工作器上：
  1. 用本机 GCC 编译稳定版（baseline）与两个告警边界对照件（controls）；
  2. 对所选样例（含值班员本轮补写的一条）逐条实跑，记录退出码/输出/超时；
  3. 把结构化原始结果回传网页，由网页侧 audit_judge 判定检出/漏检/无法判定。

编译器路径/参数、输出截断与样例比对复用 worker/runner.py，
保证与普通候选试跑使用的是同一套执行逻辑。
"""
from __future__ import annotations

import os
import shutil
import time
from typing import Any, Dict, List

import runner  # 同目录模块（agent 与 CLI 都以本目录为工作目录）

DEFAULT_COMPILE_TIMEOUT = 120
DEFAULT_SAMPLE_TIMEOUT = 30


def _compile_source(cc: str, cflags: List[str], ldflags: List[str],
                    workdir: str, source_name: str, source_code: str,
                    bin_name: str) -> Dict[str, Any]:
    """把单文件 C 源码写进工作目录并编译，返回与 runner 一致结构的编译结果。"""
    src_path = os.path.join(workdir, source_name)
    bin_path = os.path.join(workdir, bin_name)
    with open(src_path, "w", encoding="utf-8") as fh:
        fh.write(source_code)
    argv = [cc] + list(cflags) + [src_path, "-o", bin_path] + list(ldflags)
    run = runner.run_argv(argv, timeout=DEFAULT_COMPILE_TIMEOUT, cwd=workdir)
    return {
        "ok": run["rc"] == 0 and os.path.exists(bin_path),
        "argv": argv,
        "rc": run["rc"],
        "timed_out": run["timed_out"],
        "duration_ms": run["duration_ms"],
        "stdout": run["stdout"],
        "stderr": run["stderr"],
        "source_path": src_path,
        "binary_path": bin_path,
        "source_file": source_name,
    }


def _run_samples(binary_path: str, cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for case in cases:
        run = runner.run_argv(
            [binary_path],
            stdin_text=case.get("input", ""),
            timeout=int(case.get("timeout", DEFAULT_SAMPLE_TIMEOUT)),
        )
        out.append(runner.compare_case(case, run))
    return out


def _skipped_samples(cases: List[Dict[str, Any]], reason: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for case in cases:
        expect = case.get("expect") or {}
        out.append({
            "id": case.get("id", "?"),
            "name": case.get("name", case.get("id", "?")),
            "passed": False,
            "skipped": True,
            "mismatch_kind": None,
            "reasons": [reason],
            "expected_rc": expect.get("rc", 0),
            "actual_rc": None,
            "expected_stdout_contains": list(expect.get("stdout_contains", []) or []),
            "expected_stderr_contains": list(expect.get("stderr_contains", []) or []),
            "timed_out": False,
            "duration_ms": 0,
            "stdout": "",
            "stderr": "",
        })
    return out


def execute_audit(job: Dict[str, Any], work_root: str = "/tmp/gsb-audit-runs") -> Dict[str, Any]:
    """执行一次样例核查任务。job 字段见 web/app/store.py 的审计任务载荷。"""
    started_at = runner.now_iso()
    t0 = time.monotonic()

    job_id = str(job.get("job_id", "audit-unknown"))
    audit_id = str(job.get("audit_id") or job.get("round_id") or "audit-unknown")
    profile = str(job.get("profile", "debian12"))
    baseline = job.get("baseline") or {}
    controls = job.get("controls") or []
    cases: List[Dict[str, Any]] = job.get("samples") or []

    cc = str(baseline.get("cc", "gcc") or "gcc")
    cflags = list(baseline.get("cflags", []) or [])
    ldflags = list(baseline.get("ldflags", []) or [])
    gcc = runner.gcc_info(cc)

    safe_id = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in job_id)
    workdir = os.path.join(work_root, safe_id)
    if os.path.exists(workdir):
        shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir, exist_ok=True)

    failure_reasons: List[str] = []

    # ---------- 稳定版（原版） ----------
    base_source = str(baseline.get("source_code", "") or "")
    base_compile = _compile_source(
        cc, cflags, ldflags, workdir,
        os.path.basename(str(baseline.get("source_file", "gw_inspect.c") or "gw_inspect.c")),
        base_source, "baseline_bin",
    )
    if base_compile["ok"]:
        baseline_samples = _run_samples(base_compile["binary_path"], cases)
    else:
        err = (base_compile["stderr"] or base_compile["stdout"]).strip()
        tail = " / ".join([ln for ln in err.splitlines() if ln.strip()][-4:]) or f"gcc rc={base_compile['rc']}"
        failure_reasons.append(f"[{profile}] 稳定版编译失败（{gcc.get('version') or cc}）：{tail}")
        baseline_samples = _skipped_samples(cases, "稳定版编译失败，样例未执行")

    baseline_block = {"compile": base_compile, "samples": baseline_samples}

    # ---------- 两个对照件 ----------
    control_blocks: List[Dict[str, Any]] = []
    for idx, ctrl in enumerate(controls):
        cid = str(ctrl.get("id", f"control-{idx}"))
        src_name = os.path.basename(str(ctrl.get("source_file", f"{cid}.c") or f"{cid}.c"))
        comp = _compile_source(
            cc, cflags, ldflags, workdir,
            f"ctrl_{idx}_{src_name}", str(ctrl.get("source_code", "") or ""),
            f"control_{idx}_bin",
        )
        if comp["ok"]:
            samples = _run_samples(comp["binary_path"], cases)
        else:
            err = (comp["stderr"] or comp["stdout"]).strip()
            tail = " / ".join([ln for ln in err.splitlines() if ln.strip()][-3:]) or f"gcc rc={comp['rc']}"
            failure_reasons.append(f"[{profile}] 对照件 {cid} 编译失败：{tail}")
            samples = _skipped_samples(cases, "对照件编译失败，样例未执行")
        control_blocks.append({
            "id": cid,
            "label": ctrl.get("label", cid),
            "mutation": ctrl.get("mutation", ""),
            "boundary_hint": ctrl.get("boundary_hint", ""),
            "metric": ctrl.get("metric", ""),
            "warn_threshold": ctrl.get("warn_threshold"),
            "source_file": comp.get("source_file", src_name),
            "compile": comp,
            "samples": samples,
        })

    # 结构完成（可对比）的含义：稳定版与所有对照件都编译成功，
    # 且所有样例都实际执行且没有超时（逐条是否符预期由网页侧判定）。
    all_compiled = base_compile["ok"] and all(c["compile"]["ok"] for c in control_blocks)
    timed_out = any(s["timed_out"] for s in baseline_samples) or any(
        s["timed_out"] for c in control_blocks for s in c["samples"])
    completed = all_compiled and not timed_out
    if not all_compiled:
        failure_reasons.append(f"[{profile}] 存在编译失败项，本轮核查无法完成可比运行")
    if timed_out:
        failure_reasons.append(f"[{profile}] 存在样例执行超时，本轮核查无法完成可比运行")

    finished_at = runner.now_iso()
    return {
        "job_id": job_id,
        "round_id": audit_id,
        "audit_id": audit_id,
        "kind": "audit",
        "candidate_id": "audit",
        "profile": profile,
        "worker_id": job.get("worker_id", ""),
        "ok": completed,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "gcc": gcc,
        "baseline": baseline_block,
        "controls": control_blocks,
        "counts": {
            "samples": len(cases),
            "controls": len(control_blocks),
            "baseline_compile_ok": base_compile["ok"],
            "controls_compiled": sum(1 for c in control_blocks if c["compile"]["ok"]),
        },
        "failure_reasons": failure_reasons,
    }
