#!/usr/bin/env python3
"""
e2e_audit.py — 样例核查全链路自测（真实进程 + 真实 GCC 编译实跑）。

启动真实 uvicorn 网页与一个真实的 worker/agent.py（profile=debian12，
CC 默认为本机 gcc；在 Debian 12 上即 GCC 12 容器内的同一执行引擎），然后：

  A. 检出：勾选 disk-boundary（含补写的一条 CPU=85 边界样例），
     稳定版全部符合预期、磁盘对照件在 disk-boundary 不符预期、
     CPU 对照件在补写样例不符预期 → 页面结论“已检出”，含一条检出样例的预期/实测差异。
  B. 漏检：只勾选 normal / disk-warn（未触及 90% 与 85% 边界）以及补写的样例
     同时触发边界时才会检出；这里只勾选不触碰边界的样例 →
     两个对照件都符合预期 → “漏检”。
  C. 无法判定：补写一条稳定版本就不符预期的样例（期望输出稳定版并不产生），
     对照件无检出证据且样例不构成可比运行 → “无法判定”，原因指明原版不符预期。

用法:
  /workspace/.venv/bin/python scripts/e2e_audit.py [--port 8020] [--keep]
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"
WORKER_DIR = ROOT / "worker"


class HttpError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status = status
        self.body = body


def http(method: str, url: str, payload: Optional[Dict[str, Any]] = None,
         timeout: int = 30) -> Any:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body or "{}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise HttpError(exc.code, body) from exc


def wait_until(predicate, timeout: float, interval: float = 1.0, what: str = "condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(interval)
    raise TimeoutError(f"等待超时: {what}（最后状态: {last!r}）")


class Report:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""), flush=True)
        return bool(ok)

    @property
    def ok(self) -> bool:
        return all(c["ok"] for c in self.checks)


def start_process(cmd: List[str], env: Dict[str, str], log_path: Path) -> subprocess.Popen:
    log_fh = open(log_path, "wb")  # noqa: SIM115
    proc = subprocess.Popen(cmd, cwd=str(ROOT), env=env, stdout=log_fh,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            start_new_session=True)
    proc._log_fh = log_fh  # type: ignore[attr-defined]
    return proc


def stop_process(proc: Optional[subprocess.Popen]) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        try:
            proc._log_fh.close()  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


CUSTOM_CPU_EDGE = {
    "id": "cpu-edge",
    "name": "CPU 恰好 85%（告警边界）",
    "input": "node=gw-edge-audit\ncpu_pct=85.0\nmem_pct=40.0\ndisk_pct=50.0\n"
             "temp_c=58.0\nagent_running=1\n",
    "rc": 0,
    "stdout_contains": ["CHECK cpu_pct 85.00 WARN", "VERDICT=PASS"],
}

CUSTOM_BASELINE_WRONG = {
    "id": "wrong-expect",
    "name": "稳定版不会输出的片段（模拟预期写错）",
    "input": "node=gw-edge-wrong\ncpu_pct=40.0\nmem_pct=50.0\ndisk_pct=60.0\n"
             "temp_c=58.0\nagent_running=1\n",
    "rc": 0,
    "stdout_contains": ["CHECK cpu_pct 40.00 FAIL"],
}


def create_and_wait(base: str, payload: Dict[str, Any],
                    timeout: float = 120) -> Dict[str, Any]:
    created = http("POST", f"{base}/api/audits", payload)["audit"]
    aid = created["id"]

    def done():
        got = http("GET", f"{base}/api/audits/{aid}")["audit"]
        return got if got["status"] == "done" else None

    return wait_until(done, timeout=timeout, interval=1, what=f"核查 {aid} 完成")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8020)
    ap.add_argument("--python", default=os.environ.get("VENV_PYTHON", "/workspace/.venv/bin/python"))
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    py = args.python if Path(args.python).exists() else sys.executable
    base = f"http://127.0.0.1:{args.port}"
    report = Report()
    log_dir = ROOT / "docs" / "e2e-logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    server = agent = None
    try:
        web_env = dict(os.environ, CANDIDATES_DIR=str(ROOT / "candidates"),
                       CONTROLS_DIR=str(ROOT / "controls"),
                       PYTHONUNBUFFERED="1", PYTHONPATH=str(WEB_DIR))
        server = start_process(
            [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(args.port), "--log-level", "warning"],
            web_env, log_dir / "audit-web.log",
        )
        wait_until(lambda: http("GET", f"{base}/api/health")["ok"] is True,
                   timeout=40, what="web /api/health")
        report.check("FastAPI 网页启动", True, f"pid={server.pid}")

        worker_env = dict(os.environ, WEB_BASE_URL=base, PROFILE="debian12",
                          WORKER_ID="e2e-audit-deb12", CC=os.environ.get("CC", "gcc"),
                          POLL_INTERVAL="1", PYTHONUNBUFFERED="1",
                          PYTHONPATH=str(WORKER_DIR),
                          AUDIT_WORK_ROOT="/tmp/gsb-e2e-audit-runs")
        agent = start_process([py, str(WORKER_DIR / "agent.py")], worker_env,
                              log_dir / "audit-worker-deb12.log")

        def worker_online():
            st = http("GET", f"{base}/api/state")
            ws = [w for w in st["workers"] if w["profile"] == "debian12" and w["online"]]
            return ws[0] if ws else None

        w = wait_until(worker_online, timeout=40, interval=1, what="Debian12 工作器在线")
        report.check("Debian12 工作器注册在线", True,
                     w["gcc"]["version"][:60])

        catalog = http("GET", f"{base}/api/audit/catalog")
        report.check("样例核查目录包含两条基线对照件与 9 条内置样例",
                     catalog["profile"] == "debian12"
                     and len(catalog["controls"]) == 2
                     and len(catalog["builtin_samples"]) == 9,
                     f"controls={[c['id'] for c in catalog['controls']]}")

        # ---------- A. 检出 ----------
        a = create_and_wait(base, {
            "sample_ids": ["disk-boundary", "normal"],
            "custom_sample": CUSTOM_CPU_EDGE,
        })
        concl = a["conclusion"]
        ctrl = {c["id"]: c for c in a["controls"]}
        report.check("A 轮次结论为“已检出”", concl["status"] == "detected",
                     f"status={concl['status']}")
        report.check("A 磁盘 90% 对照件检出（disk-boundary）",
                     ctrl["control-disk-warn-gt"]["status"] == "detected",
                     str(ctrl["control-disk-warn-gt"].get("evidence", {}).get("sample_id")))
        report.check("A CPU 85% 对照件检出（补写 cpu-edge 样例）",
                     ctrl["control-cpu-warn-gt"]["status"] == "detected",
                     str(ctrl["control-cpu-warn-gt"].get("evidence", {}).get("sample_id")))
        ev = concl["detected"]
        report.check("A 页面可得一条检出样例及预期与实测差异",
                     ev and ev["expected"]["rc"] == ev["baseline"]["rc"]
                     and ev["control"]["mismatch_kind"] in ("output", "rc")
                     and "原版通过该样例" in ev["summary"],
                     f"sample={ev['sample_id']} expected_rc={ev['expected']['rc']} "
                     f"control_rc={ev['control']['rc']} kind={ev['control']['mismatch_kind']}")
        report.check("A 差异中包含预期输出片段",
                     any("WARN" in t for t in ev["expected"]["stdout_contains"]),
                     str(ev["expected"]["stdout_contains"]))
        samples = a["samples"]
        report.check("A 补写样例进入本轮清单并标记为本轮补写",
                     any(s.get("custom") and s["id"] == "cpu-edge" for s in samples))

        # ---------- B. 漏检 ----------
        b = create_and_wait(base, {"sample_ids": ["normal", "disk-warn"]})
        report.check("B 未触及边界的样例全部完成 → 漏检",
                     b["conclusion"]["status"] == "missed",
                     f"status={b['conclusion']['status']} "
                     f"missed={b['counts']['missed']}")
        report.check("B 两个对照件均为漏检",
                     all(c["status"] == "missed" for c in b["controls"]),
                     str([(c["id"], c["status"]) for c in b["controls"]]))

        # ---------- C. 无法判定（原版不符预期） ----------
        c = create_and_wait(base, {
            "sample_ids": ["normal"],
            "custom_sample": CUSTOM_BASELINE_WRONG,
        })
        report.check("C 原版不符预期且无检出证据 → 无法判定",
                     c["conclusion"]["status"] == "undetermined",
                     f"status={c['conclusion']['status']}")
        ctrl_c = {x["id"]: x for x in c["controls"]}
        report.check("C 无法判定原因指明原版不符预期",
                     all(any("原版不符预期" in r for r in x["reasons"])
                         for x in ctrl_c.values()),
                     str(ctrl_c["control-disk-warn-gt"]["reasons"]))

        # ---------- 快照 ----------
        st = http("GET", f"{base}/api/state")
        report.check("状态快照含三次核查历史",
                     {a["id"], b["id"], c["id"]} <= {x["id"] for x in st["audits"]},
                     f"audits={len(st['audits'])}")
        report.check("核查不会向普通候选轮次队列混入任务",
                     len(st["rounds"]) == 0, f"rounds={len(st['rounds'])}")

    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        report.check("E2E 执行过程未抛出异常", False, repr(exc))
    finally:
        if not args.keep:
            stop_process(agent)
            stop_process(server)
        out = ROOT / "docs" / "audit-e2e-report.json"
        out.write_text(json.dumps({"ok": report.ok, "checks": report.checks},
                                  ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[e2e-audit] 报告已写入 {out}")
        print(f"[e2e-audit] 结论: {'全部通过' if report.ok else '存在失败项'} "
              f"({sum(1 for x in report.checks if x['ok'])}/{len(report.checks)})")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
