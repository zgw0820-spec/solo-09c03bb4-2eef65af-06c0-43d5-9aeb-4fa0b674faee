"""
样例核查 API 自测：目录/参数校验 → 建核查轮次 → Debian12 工作器认领 →
回传结构化的稳定版+对照件实跑结果 → 检出 / 漏检 / 无法判定三类判定。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

WEB_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB_DIR))

from app.main import app, store  # noqa: E402

DISK = "control-disk-warn-gt"
CPU = "control-cpu-warn-gt"
BASE = "gw-inspect-v1-stable"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def reset_store():
    store.rounds.clear()
    store.workers.clear()
    store.current_round_id = None
    store.audits.clear()
    store.current_audit_id = None
    yield


def _create(client: TestClient, sample_ids, custom=None):
    resp = client.post("/api/audits", json={"sample_ids": sample_ids, "custom_sample": custom})
    assert resp.status_code == 201, resp.text
    return resp.json()["audit"]


def _claim(client: TestClient, profile="debian12", worker_id="w-audit"):
    return client.post("/api/worker/claim",
                       json={"profile": profile, "worker_id": worker_id}).json().get("job")


def _claim_all(client: TestClient, audit_id: str, worker_id="w-audit"):
    """认领该核查轮次的两个对照件任务。"""
    jobs = []
    while True:
        job = _claim(client, worker_id=worker_id)
        if job is None:
            break
        assert job["kind"] == "audit"
        if job["audit_id"] == audit_id:
            jobs.append(job)
        if len(jobs) >= 2:
            break
    assert len(jobs) == 2, jobs
    return {j["control_id"]: j for j in jobs}


def _sample_run(case, compile_ok=True, pass_all=True, fail_ids=(), mismatch_kind="output",
                timed_out=False, baseline_forced_fail=()):
    """构造某一样例的实跑记录（结构对齐 worker/audit.py + runner.compare_case）。"""
    if not compile_ok:
        return {"id": case["id"], "name": case.get("name", case["id"]), "passed": False,
                "skipped": True, "mismatch_kind": None, "reasons": ["编译失败，样例未执行"],
                "expected_rc": case["expect"]["rc"], "actual_rc": None, "timed_out": False,
                "expected_stdout_contains": case["expect"].get("stdout_contains", []),
                "expected_stderr_contains": case["expect"].get("stderr_contains", []),
                "duration_ms": 0, "stdout": "", "stderr": ""}
    if case["id"] in baseline_forced_fail:
        return {"id": case["id"], "name": case.get("name", case["id"]), "passed": False,
                "skipped": False, "mismatch_kind": "output",
                "reasons": ["标准输出缺少期望片段：'CHECK cpu_pct 85.00 WARN'"],
                "expected_rc": case["expect"]["rc"], "actual_rc": case["expect"]["rc"],
                "expected_stdout_contains": case["expect"].get("stdout_contains", []),
                "expected_stderr_contains": case["expect"].get("stderr_contains", []),
                "timed_out": False, "duration_ms": 3, "stdout": "CHECK cpu_pct 85.00 OK\n",
                "stderr": ""}
    fails = case["id"] in fail_ids
    return {"id": case["id"], "name": case.get("name", case["id"]), "passed": not fails,
            "skipped": False, "mismatch_kind": (mismatch_kind if fails else None),
            "reasons": (["标准输出缺少期望片段：'CHECK ... WARN'"] if fails else []),
            "expected_rc": case["expect"]["rc"],
            "actual_rc": (case["expect"]["rc"] + 1 if fails and mismatch_kind == "rc"
                          else case["expect"]["rc"]),
            "expected_stdout_contains": case["expect"].get("stdout_contains", []),
            "expected_stderr_contains": case["expect"].get("stderr_contains", []),
            "timed_out": timed_out, "duration_ms": 3, "stdout": "CHECK ...\n", "stderr": ""}


def _result(job, *, baseline_compile_ok=True, fail_samples=(),
            baseline_fail_samples=(), control_compile_ok=True,
            control_fail_samples=(), control_timeout_samples=()):
    audit = store.audits[job["round_id"]]
    cases = audit["samples"]
    baseline = {
        "compile": {"ok": baseline_compile_ok, "rc": 0 if baseline_compile_ok else 1,
                    "stderr": "" if baseline_compile_ok else "fatal error: simulated",
                    "stdout": "", "timed_out": False, "duration_ms": 10, "argv": ["gcc"]},
        "samples": [_sample_run(c, compile_ok=baseline_compile_ok,
                                fail_ids=(fail_samples if baseline_compile_ok else ()),
                                baseline_forced_fail=baseline_fail_samples) for c in cases],
    }
    ctrl_payload = job["controls"][0]
    cid = ctrl_payload["id"]
    control_block = {
        "id": cid,
        "label": ctrl_payload.get("label", cid),
        "mutation": ctrl_payload.get("mutation", ""),
        "boundary_hint": ctrl_payload.get("boundary_hint", ""),
        "metric": ctrl_payload.get("metric", ""),
        "warn_threshold": ctrl_payload.get("warn_threshold"),
        "source_file": ctrl_payload.get("source_file", "gw_inspect.c"),
        "compile": {"ok": control_compile_ok, "rc": 0 if control_compile_ok else 1,
                    "stderr": "" if control_compile_ok else "fatal error: simulated control",
                    "stdout": "", "timed_out": False, "duration_ms": 10, "argv": ["gcc"]},
        "samples": [_sample_run(c, compile_ok=control_compile_ok,
                                fail_ids=(control_fail_samples if control_compile_ok else ()),
                                mismatch_kind="output",
                                timed_out=(c["id"] in control_timeout_samples))
                    for c in cases],
    }
    for s in control_block["samples"]:
        if s["timed_out"]:
            s["passed"] = False
            s["mismatch_kind"] = None
            s["reasons"] = ["样例执行超时"]
            s["actual_rc"] = None
    all_compiled = baseline_compile_ok and control_compile_ok
    timed_out = any(s["timed_out"] for s in baseline["samples"]) or any(
        s["timed_out"] for c in [control_block] for s in c["samples"])
    return {
        "job_id": job["job_id"],
        "round_id": job["round_id"],
        "audit_id": job["round_id"],
        "kind": "audit",
        "profile": job["profile"],
        "worker_id": "w-audit",
        "ok": all_compiled and not timed_out,
        "started_at": "2026-12-03T00:00:00.000Z",
        "finished_at": "2026-12-03T00:00:01.000Z",
        "duration_ms": 900,
        "gcc": {"cc": "gcc", "version": "gcc (Debian 12.2.0-14+deb12u1) 12.2.0"},
        "baseline": baseline,
        "controls": [control_block],
        "counts": {"samples": len(cases), "controls": 1,
                   "baseline_compile_ok": baseline_compile_ok,
                   "controls_compiled": 1 if control_compile_ok else 0},
        "failure_reasons": [] if all_compiled else ["simulated failure"],
        "control_id": cid,
    }


def _submit(client: TestClient, result) -> None:
    resp = client.post("/api/worker/result", json=result)
    assert resp.status_code == 200, resp.text


def _get(client: TestClient, aid):
    return client.get(f"/api/audits/{aid}").json()["audit"]


# ---------------- 目录与参数校验 ----------------

def test_catalog_and_sample_load(client: TestClient):
    cat = client.get("/api/audit/catalog").json()
    assert cat["profile"] == "debian12"
    assert cat["baseline"]["loaded"] is True
    ids = [s["id"] for s in cat["builtin_samples"]]
    assert "disk-boundary" in ids and "normal" in ids and len(ids) == 9
    assert len(cat["controls"]) == 2
    assert {c["id"] for c in cat["controls"]} == {DISK, CPU}
    assert all(c["loaded"] for c in cat["controls"])
    # 对外目录不回传内置样例的完整输入
    assert "input" not in cat["builtin_samples"][0]


def test_create_audit_validation(client: TestClient):
    assert client.post("/api/audits", json={"sample_ids": []}).status_code == 422
    assert client.post("/api/audits",
                       json={"sample_ids": ["no-such-sample"]}).status_code == 404
    # 补写样例必须有输入且至少一个输出片段
    assert client.post("/api/audits", json={
        "sample_ids": [], "custom_sample": {"input": "", "rc": 0,
                                            "stdout_contains": ["x"]}}).status_code == 422
    assert client.post("/api/audits", json={
        "sample_ids": [], "custom_sample": {"input": "node=x\n", "rc": 0}}).status_code == 422


def test_create_audit_with_builtin_and_custom(client: TestClient):
    audit = _create(client, ["disk-boundary", "normal"], custom={
        "id": "cpu-edge", "name": "CPU 恰好 85 边界",
        "input": "node=gw-edge-audit\ncpu_pct=85.0\nmem_pct=50.0\n"
                 "disk_pct=60.0\ntemp_c=58.0\nagent_running=1\n",
        "rc": 0, "stdout_contains": ["CHECK cpu_pct 85.00 WARN"], "stderr_contains": [],
    })
    assert audit["sample_count"] == 3
    assert audit["custom_added"] is True
    ids = [s["id"] for s in audit["samples"]]
    assert ids == ["disk-boundary", "normal", "cpu-edge"]
    custom = next(s for s in audit["samples"] if s["id"] == "cpu-edge")
    assert custom["custom"] is True and custom["expect"]["rc"] == 0
    assert custom["expect"]["stdout_contains"] == ["CHECK cpu_pct 85.00 WARN"]
    assert client.get(f"/api/audits/{audit['id']}").status_code == 200
    assert client.get("/api/audits/A-NOPE").status_code == 404


def test_custom_only_audit(client: TestClient):
    audit = _create(client, [], custom={
        "id": "disk-exact", "input": "node=n\ndisk_pct=90.0\ncpu_pct=10.0\n"
        "mem_pct=20.0\ntemp_c=40.0\nagent_running=1\n",
        "rc": 0, "stdout_contains": ["CHECK disk_pct 90.00 WARN", "VERDICT=PASS"],
    })
    assert audit["sample_count"] == 1 and audit["custom_added"] is True


# ---------------- 认领与判定 ----------------

def test_audit_job_payload_and_detected(client: TestClient):
    audit = _create(client, ["disk-boundary", "normal"], custom={
        "id": "cpu-edge",
        "name": "CPU 恰好 85 边界",
        "input": "node=n\ncpu_pct=85.0\nmem_pct=20.0\ndisk_pct=30.0\n"
                 "temp_c=40.0\nagent_running=1\n",
        "rc": 0, "stdout_contains": ["CHECK cpu_pct 85.00 WARN"],
    })
    jobs = _claim_all(client, audit["id"])
    disk_job, cpu_job = jobs[DISK], jobs[CPU]
    assert disk_job["kind"] == "audit" and disk_job["profile"] == "debian12"
    assert disk_job["baseline"]["source_code"].startswith("/*")
    assert [c["id"] for c in disk_job["controls"]] == [DISK]
    assert len(disk_job["samples"]) == 3
    assert cpu_job["samples"][-1]["custom"] is True

    # 对照件磁盘在 disk-boundary 检出；CPU 对照件在 cpu-edge 检出
    _submit(client, _result(disk_job, control_fail_samples={"disk-boundary"}))
    _submit(client, _result(cpu_job, control_fail_samples={"cpu-edge"}))
    got = _get(client, audit["id"])
    assert got["status"] == "done"
    assert got["conclusion"]["status"] == "detected"
    both = {c["id"]: c for c in got["controls"]}
    assert both[DISK]["status"] == "detected"
    assert both[CPU]["status"] == "detected"
    ev = got["conclusion"]["detected"]
    assert ev["sample_id"] in ("disk-boundary", "cpu-edge")
    assert ev["baseline"]["rc"] == ev["expected"]["rc"]
    assert ev["control"]["mismatch_kind"] == "output"
    assert any("CHECK disk_pct 90.00 WARN" in t
               for t in ev["expected"]["stdout_contains"]) or \
        any("CHECK cpu_pct 85.00 WARN" in t for t in ev["expected"]["stdout_contains"])
    assert "原版通过该样例" in ev["summary"]


def test_audit_shows_detected_before_other_control_finishes(client: TestClient):
    """一个对照件已检出即可先显示结论，另一个仍在运行。"""
    audit = _create(client, ["disk-boundary"])
    jobs = _claim_all(client, audit["id"])
    _submit(client, _result(jobs[DISK], control_fail_samples={"disk-boundary"}))
    got = _get(client, audit["id"])
    assert got["conclusion"]["status"] == "detected"
    assert got["status"] == "done"
    cpu = next(c for c in got["controls"] if c["id"] == CPU)
    assert cpu["status"] == "pending"
    assert got["counts"]["jobs_terminal"] == 1


def test_audit_missed_only_when_all_comparable(client: TestClient):
    audit = _create(client, ["normal", "disk-warn"])
    jobs = _claim_all(client, audit["id"])
    # 对照件在所有样例上都符合预期（且稳定版全部符合预期）→ 漏检
    _submit(client, _result(jobs[DISK]))
    _submit(client, _result(jobs[CPU]))
    got = _get(client, audit["id"])
    assert got["conclusion"]["status"] == "missed"
    assert all(c["status"] == "missed" for c in got["controls"])
    assert got["conclusion"]["controls_missed"] == 2
    assert all(c["detected_samples"] == 0 for c in got["controls"])


def test_audit_undetermined_on_baseline_mismatch(client: TestClient):
    audit = _create(client, ["normal", "disk-boundary"])
    jobs = _claim_all(client, audit["id"])
    # 原版在 disk-boundary 不符预期 → 该样例不能作为检出证据，
    # 全部样例都不是可比运行 → 无法判定，而非漏检
    for job in jobs.values():
        _submit(client, _result(job, baseline_fail_samples={"disk-boundary"}))
    got = _get(client, audit["id"])
    assert got["conclusion"]["status"] == "undetermined"
    ctrl = got["controls"][0]
    assert ctrl["status"] == "undetermined"
    assert any("原版不符预期" in r for r in ctrl["reasons"])


def test_audit_undetermined_on_compile_failure(client: TestClient):
    audit = _create(client, ["normal"])
    jobs = _claim_all(client, audit["id"])
    _submit(client, _result(jobs[DISK]))
    _submit(client, _result(jobs[CPU], control_compile_ok=False))
    got = _get(client, audit["id"])
    assert got["conclusion"]["status"] == "undetermined"
    cpu = next(c for c in got["controls"] if c["id"] == CPU)
    assert cpu["status"] == "undetermined" and "编译失败" in "".join(cpu["reasons"])
    disk = next(c for c in got["controls"] if c["id"] == DISK)
    assert disk["status"] == "missed"


def test_audit_undetermined_on_timeout(client: TestClient):
    audit = _create(client, ["normal", "disk-boundary"])
    jobs = _claim_all(client, audit["id"])
    _submit(client, _result(jobs[DISK]))
    _submit(client, _result(jobs[CPU], control_timeout_samples={"normal"}))
    got = _get(client, audit["id"])
    cpu = next(c for c in got["controls"] if c["id"] == CPU)
    assert cpu["status"] == "undetermined"
    assert any("超时" in r for r in cpu["reasons"])


def test_audit_abnormal_exit_is_not_evidence(client: TestClient):
    """对照件被信号终止（负退出码）不是“正常退出”，不能判检出。"""
    audit = _create(client, ["disk-boundary"])
    jobs = _claim_all(client, audit["id"])
    broken = _result(jobs[DISK])
    # 把对照件在该样例改成“崩溃”：负 rc，且不符合预期
    for s in broken["controls"][0]["samples"]:
        if s["id"] == "disk-boundary":
            s["passed"] = False
            s["actual_rc"] = -9
            s["mismatch_kind"] = "rc"
            s["reasons"] = ["退出码不符：期望 0，实际 -9"]
    _submit(client, broken)
    _submit(client, _result(jobs[CPU]))
    got = _get(client, audit["id"])
    disk = next(c for c in got["controls"] if c["id"] == DISK)
    assert disk["status"] == "undetermined"
    assert any("异常退出" in r for r in disk["reasons"])
    assert got["conclusion"]["status"] != "detected"


def test_audit_pending_until_job_terminal(client: TestClient):
    audit = _create(client, ["normal"])
    jobs = _claim_all(client, audit["id"])
    got = _get(client, audit["id"])
    assert got["status"] == "running"
    assert got["conclusion"]["status"] == "pending"
    assert all(c["status"] == "pending" for c in got["controls"])

    # 检出优先：一个对照件检出、另一个无法判定，整体仍显示已检出
    _submit(client, _result(jobs[DISK], control_fail_samples={"normal"}))
    _submit(client, _result(jobs[CPU], control_compile_ok=False))
    got2 = _get(client, audit["id"])
    assert got2["status"] == "done"
    assert got2["conclusion"]["status"] == "detected"
    cpu = next(c for c in got2["controls"] if c["id"] == CPU)
    assert cpu["status"] == "undetermined"


def test_audit_missing_control_record_undetermined(client: TestClient):
    audit = _create(client, ["normal"])
    jobs = _claim_all(client, audit["id"])
    _submit(client, _result(jobs[DISK]))
    # CPU 任务回传了结果但没有对应 control 执行块（模拟异常回传）
    broken = _result(jobs[CPU])
    broken["controls"] = []
    _submit(client, broken)
    got = _get(client, audit["id"])
    cpu = next(c for c in got["controls"] if c["id"] == CPU)
    assert cpu["status"] == "undetermined"
    assert any("缺少该对照件" in r for r in cpu["reasons"])


# ---------------- 页面与状态快照 ----------------

def test_state_snapshot_exposes_audit(client: TestClient):
    audit = _create(client, ["normal"])
    st = client.get("/api/state").json()
    assert st["current_audit_id"] == audit["id"]
    assert st["current_audit"]["sample_count"] == 1
    assert st["audit_catalog"]["profile"] == "debian12"
    assert st["audits"][0]["id"] == audit["id"]
    assert "input" not in st["audit_catalog"]["builtin_samples"][0]


def test_index_and_audit_script(client: TestClient):
    assert client.get("/").status_code == 200
    js = client.get("/static/audit.js")
    assert js.status_code == 200 and "样例核查" in js.text
    html = client.get("/").text
    assert "样例核查" in html and "/static/audit.js" in html
