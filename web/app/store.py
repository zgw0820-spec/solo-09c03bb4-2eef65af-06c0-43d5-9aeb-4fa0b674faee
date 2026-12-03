"""
store.py — 试跑平台的内存状态与编排逻辑（线程安全）。

核心不变量（对应需求“旧轮结果不能给新轮放行”）:
  * 每次“开始试跑”都创建一个全新的 Round（含唯一 round_id）；
  * 每个 (round, candidate, profile) 对应一个 Job，任务载荷在创建时
    固化候选源码内容与 sha256；
  * 双端兼容性结论与下载放行只依据“该 round 内”的两个 Job 结果计算；
  * 下载接口以 URL 中的 round_id 为准，绝不参考其它轮次的通过记录。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import audit_judge

PROFILES: Dict[str, Dict[str, str]] = {
    "debian11": {
        "id": "debian11",
        "label": "Debian 11",
        "codename": "bullseye",
        "gcc_hint": "GCC 10.2",
        "glibc_hint": "glibc 2.31",
        "docker_image": "debian:11",
    },
    "debian12": {
        "id": "debian12",
        "label": "Debian 12",
        "codename": "bookworm",
        "gcc_hint": "GCC 12.2",
        "glibc_hint": "glibc 2.36",
        "docker_image": "debian:12",
    },
}
PROFILE_ORDER = ["debian11", "debian12"]

JOB_STATUSES = {"queued", "claimed", "running", "succeeded", "failed"}
# 工作器认领后超过该秒数没有终态，视为租约过期（可重新排队）
LEASE_TIMEOUT_SECONDS = 240
WORKER_ONLINE_SECONDS = 45
MAX_DELAY_SECONDS = 120

# 样例核查固定使用 Debian 12 工作器（GCC 编译并实跑稳定版与两个对照件）
AUDIT_PROFILE = "debian12"
AUDIT_MAX_SAMPLES = 20
AUDIT_INPUT_MAX_BYTES = 64 * 1024
AUDIT_OUTPUT_FRAGMENT_MAX = 300

AUDIT_CONTROLS: List[Dict[str, Any]] = [
    {
        "id": "control-disk-warn-gt",
        "label": "磁盘 90% 告警边界对照件",
        "metric": "disk_pct",
        "warn_threshold": 90.0,
        "mutation": "磁盘告警条件由“达到 90% 即告警”（>=）改为“超过 90% 才告警”（>）",
        "boundary_hint": "覆盖边界：disk_pct 恰好 90.0 时是否告警",
        "dir": "disk-warn-gt",
    },
    {
        "id": "control-cpu-warn-gt",
        "label": "CPU 85% 告警边界对照件",
        "metric": "cpu_pct",
        "warn_threshold": 85.0,
        "mutation": "CPU 告警条件由“达到 85% 即告警”（>=）改为“超过 85% 才告警”（>）",
        "boundary_hint": "覆盖边界：cpu_pct 恰好 85.0 时是否告警",
        "dir": "cpu-warn-gt",
    },
]

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CANDIDATES_DIR = _REPO_ROOT / "candidates"
DEFAULT_CONTROLS_DIR = _REPO_ROOT / "controls"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def short_id(prefix: str, n: int = 4) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:n]}"


def round_id_now() -> str:
    return "R-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_catalog(candidates_dir: Path) -> List[Dict[str, Any]]:
    """扫描 candidates/<id>/candidate.json，装载源码与共享样例。"""
    catalog: List[Dict[str, Any]] = []
    if not candidates_dir.exists():
        return catalog
    for manifest_path in sorted(candidates_dir.glob("*/candidate.json")):
        cdir = manifest_path.parent
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        source_file = manifest["source_file"]
        source_path = cdir / source_file
        source_code = source_path.read_text(encoding="utf-8")
        samples_rel = manifest.get("samples_file", "../samples.json")
        samples_path = (cdir / samples_rel).resolve()
        with open(samples_path, "r", encoding="utf-8") as fh:
            samples_doc = json.load(fh)
        compile_cfg = manifest.get("compile", {})
        catalog.append({
            "id": manifest["id"],
            "name": manifest.get("name", manifest["id"]),
            "version": manifest.get("version", ""),
            "kind": manifest.get("kind", ""),
            "summary": manifest.get("summary", ""),
            "description": manifest.get("description", ""),
            "notes": manifest.get("notes", ""),
            "expectation": manifest.get("expectation", ""),
            "source_file": source_file,
            "source_code": source_code,
            "source_sha256": sha256_text(source_code),
            "source_bytes": len(source_code.encode("utf-8")),
            "compile": {
                "cc": compile_cfg.get("cc", "gcc"),
                "cflags": compile_cfg.get("cflags", ["-std=c11", "-Wall", "-Wextra", "-O2"]),
                "ldflags": compile_cfg.get("ldflags", []),
            },
            "samples": samples_doc.get("cases", []),
            "samples_schema": samples_doc.get("schema", ""),
            "sample_count": len(samples_doc.get("cases", [])),
            "candidate_dir": str(cdir),
        })
    return catalog


def load_control_sources(controls_dir: Path) -> Dict[str, Dict[str, Any]]:
    """装载两个告警边界对照件源码（controls/<dir>/gw_inspect.c）。"""
    out: Dict[str, Dict[str, Any]] = {}
    for spec in AUDIT_CONTROLS:
        path = controls_dir / spec["dir"] / "gw_inspect.c"
        if not path.exists():
            continue
        code = path.read_text(encoding="utf-8")
        out[spec["id"]] = {
            "source_file": "gw_inspect.c",
            "source_code": code,
            "source_sha256": sha256_text(code),
        }
    return out


class Store:
    def __init__(self, candidates_dir: Optional[str] = None) -> None:
        self.candidates_dir = Path(candidates_dir or os.environ.get("CANDIDATES_DIR")
                                    or DEFAULT_CANDIDATES_DIR)
        self.candidates: Dict[str, Dict[str, Any]] = {
            c["id"]: c for c in load_catalog(self.candidates_dir)
        }
        self._lock = threading.RLock()
        self.workers: Dict[str, Dict[str, Any]] = {}
        self.rounds: Dict[str, Dict[str, Any]] = {}
        self.current_round_id: Optional[str] = None

        # 样例核查
        self.controls_dir = Path(os.environ.get("CONTROLS_DIR") or DEFAULT_CONTROLS_DIR)
        self.control_sources = load_control_sources(self.controls_dir)
        self.audits: Dict[str, Dict[str, Any]] = {}
        self.current_audit_id: Optional[str] = None
        base_id = os.environ.get("AUDIT_BASELINE_ID", "gw-inspect-v1-stable")
        self.audit_baseline_id = base_id

    # ---------- 候选目录 ----------

    def list_candidates(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for cid, c in self.candidates.items():
                out.append({k: v for k, v in c.items()
                            if k not in ("source_code", "samples", "candidate_dir")})
            return out

    def get_candidate(self, cid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self.candidates.get(cid)

    def source_view(self, cid: str) -> Optional[Dict[str, Any]]:
        c = self.get_candidate(cid)
        if c is None:
            return None
        return {
            "id": c["id"], "name": c["name"], "version": c["version"],
            "source_file": c["source_file"], "source_code": c["source_code"],
            "source_sha256": c["source_sha256"],
        }

    # ---------- 工作器 ----------

    def _upsert_worker(self, info: Dict[str, Any]) -> Dict[str, Any]:
        wid = info.get("worker_id") or f"{info.get('profile', '?')}-unknown"
        now = time.time()
        prev = self.workers.get(wid, {})
        rec = {
            "worker_id": wid,
            "profile": info.get("profile", prev.get("profile", "")),
            "info": info,
            "registered_at": prev.get("registered_at", now),
            "last_seen": now,
            "jobs_done": prev.get("jobs_done", 0),
        }
        self.workers[wid] = rec
        return rec

    def register_worker(self, info: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            return self._upsert_worker(info)

    def heartbeat(self, info: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            return self._upsert_worker(info)

    def worker_snapshot(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            result = []
            for rec in self.workers.values():
                age = now - rec["last_seen"]
                info = rec.get("info", {})
                result.append({
                    "worker_id": rec["worker_id"],
                    "profile": rec["profile"],
                    "online": age <= WORKER_ONLINE_SECONDS,
                    "last_seen_seconds": int(age),
                    "registered_at": rec["registered_at"],
                    "jobs_done": rec["jobs_done"],
                    "os": info.get("os", {}),
                    "gcc": info.get("gcc", {}),
                    "cc": info.get("cc", "gcc"),
                })
            result.sort(key=lambda w: (w["profile"], w["worker_id"]))
            return result

    # ---------- 轮次与任务 ----------

    def create_round(self, candidate_ids: List[str],
                     delays: Optional[Dict[str, Dict[str, float]]] = None) -> Dict[str, Any]:
        delays = delays or {}
        with self._lock:
            missing = [cid for cid in candidate_ids if cid not in self.candidates]
            if missing:
                raise KeyError(f"未知候选: {', '.join(missing)}")
            # 去重并保持顺序
            seen = set()
            ordered_ids: List[str] = []
            for cid in candidate_ids:
                if cid not in seen:
                    seen.add(cid)
                    ordered_ids.append(cid)
            rid = round_id_now()
            now_ts = time.time()
            round_delays: Dict[str, Dict[str, float]] = {}
            jobs: Dict[str, Dict[str, Any]] = {}
            for cid in ordered_ids:
                cdelays = delays.get(cid, {}) or {}
                round_delays[cid] = {}
                for profile in PROFILE_ORDER:
                    try:
                        d = float(cdelays.get(profile, 0) or 0)
                    except (TypeError, ValueError):
                        d = 0.0
                    d = max(0.0, min(MAX_DELAY_SECONDS, d))
                    round_delays[cid][profile] = d
                    jid = short_id("J", 10)
                    job = {
                        "id": jid,
                        "round_id": rid,
                        "candidate_id": cid,
                        "profile": profile,
                        "source_sha256": self.candidates[cid]["source_sha256"],
                        "delay_seconds": d,
                        "status": "queued",
                        "attempts": 0,
                        "created_ts": now_ts,
                        "created_at": utc_now_iso(),
                        "updated_at": utc_now_iso(),
                        "claimed_by": None,
                        "claimed_at": None,
                        "started_at": None,
                        "finished_at": None,
                        "result": None,
                    }
                    jobs[jid] = job
            rnd = {
                "id": rid,
                "created_at": utc_now_iso(),
                "created_ts": now_ts,
                "status": "running",
                "candidate_ids": ordered_ids,
                "delays": round_delays,
                "jobs": jobs,
            }
            self.rounds[rid] = rnd
            self.current_round_id = rid
            return self.round_public(rnd)

    def _reap_leases_locked(self, now: float) -> None:
        for rnd in list(self.rounds.values()) + list(self.audits.values()):
            for job in rnd["jobs"].values():
                if job["status"] not in ("claimed", "running"):
                    continue
                age = now - job.get("updated_ts", job["created_ts"])
                if age <= LEASE_TIMEOUT_SECONDS:
                    continue
                if job["attempts"] >= 3:
                    job["status"] = "failed"
                    job["finished_at"] = utc_now_iso()
                    job["result"] = {
                        "ok": False,
                        "job_id": job["id"],
                        "round_id": job["round_id"],
                        "profile": job["profile"],
                        "failure_reasons": ["工作器租约超时且重试次数用尽，任务判定失败"],
                        "compile": {"ok": False, "stderr": "lease timeout"},
                        "samples": [], "counts": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
                    }
                else:
                    job["status"] = "queued"
                    job["claimed_by"] = None
                    job["claimed_at"] = None
                    job["updated_at"] = utc_now_iso()
                    job["updated_ts"] = now

    def claim_job(self, profile: str, worker_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            now = time.time()
            self._reap_leases_locked(now)
            self._touch_worker_locked(worker_id, profile)
            # FIFO：先核查任务（sort_ts 更早/优先级更前），再候选试跑任务
            pending: List[tuple] = []
            for rnd in self.audits.values():
                for job in rnd["jobs"].values():
                    if job["profile"] == profile and job["status"] == "queued":
                        pending.append((0, job["created_ts"], job["id"], "audit", job, rnd))
            for rnd in self.rounds.values():
                for job in rnd["jobs"].values():
                    if job["profile"] == profile and job["status"] == "queued":
                        pending.append((1, job["created_ts"], job["id"], "round", job, rnd))
            if not pending:
                return None
            _, _, _, kind, job, rnd = sorted(pending, key=lambda t: t[:3])[0]
            job["status"] = "claimed"
            job["attempts"] += 1
            job["claimed_by"] = worker_id
            job["claimed_at"] = utc_now_iso()
            job["updated_at"] = job["claimed_at"]
            job["updated_ts"] = now
            if kind == "audit":
                return {"job": self._audit_payload_locked(job, worker_id)}
            c = self.candidates[job["candidate_id"]]
            payload = {
                "job_id": job["id"],
                "round_id": job["round_id"],
                "candidate_id": job["candidate_id"],
                "profile": job["profile"],
                "delay_seconds": job["delay_seconds"],
                "worker_id": worker_id,
                "candidate": {
                    "id": c["id"],
                    "name": c["name"],
                    "version": c["version"],
                    "source_file": c["source_file"],
                    "source_code": c["source_code"],
                    "cc": c["compile"]["cc"],
                    "cflags": c["compile"]["cflags"],
                    "ldflags": c["compile"]["ldflags"],
                },
                "samples": c["samples"],
            }
            return {"job": payload}

    def start_job(self, job_id: str, worker_id: str) -> bool:
        with self._lock:
            found = self._find_job_locked(job_id)
            if found is None:
                return False
            _, job = found
            if job["status"] in ("claimed", "queued"):
                job["status"] = "running"
                job["started_at"] = utc_now_iso()
                job["updated_at"] = job["started_at"]
                job["updated_ts"] = time.time()
            self._touch_worker_locked(worker_id, job["profile"])
            return True

    def submit_result(self, result: Dict[str, Any]) -> tuple[bool, str]:
        with self._lock:
            job_id = result.get("job_id", "")
            found = self._find_job_locked(job_id)
            if found is None:
                return False, f"未知 job_id: {job_id}"
            kind, job = found
            if result.get("round_id") and result["round_id"] != job["round_id"]:
                return False, "结果 round_id 与任务所属轮次不一致，已拒绝（防止旧轮/串轮结果写入）"
            if result.get("profile") and result["profile"] != job["profile"]:
                return False, "结果 profile 与任务目标环境不一致，已拒绝"
            job["result"] = result
            job["status"] = "succeeded" if result.get("ok") else "failed"
            job["finished_at"] = result.get("finished_at") or utc_now_iso()
            job["updated_at"] = job["finished_at"]
            job["updated_ts"] = time.time()
            worker_id = result.get("worker_id") or job.get("claimed_by")
            if worker_id and worker_id in self.workers:
                self.workers[worker_id]["jobs_done"] += 1
                self.workers[worker_id]["last_seen"] = time.time()
            if kind == "audit":
                self._refresh_audit_status_locked(job["round_id"])
            else:
                self._refresh_round_status_locked(job["round_id"])
            return True, "ok"

    def update_delay(self, job_id: str, delay: float) -> tuple[bool, str]:
        with self._lock:
            found = self._find_job_locked(job_id)
            if found is None:
                return False, "未知任务"
            kind, job = found
            if kind == "audit":
                return False, f"样例核查任务（{job['status']}）不支持调整延迟"
            if job["status"] != "queued":
                return False, f"该项已处于 {job['status']} 状态，延迟只能在排队未认领时调整"
            delay = max(0.0, min(MAX_DELAY_SECONDS, float(delay)))
            job["delay_seconds"] = delay
            job["updated_at"] = utc_now_iso()
            job["updated_ts"] = time.time()
            return True, "ok"

    def _touch_worker_locked(self, worker_id: str, profile: str) -> None:
        if worker_id and worker_id in self.workers:
            self.workers[worker_id]["last_seen"] = time.time()
            if profile:
                self.workers[worker_id]["profile"] = profile

    def _find_job_locked(self, job_id: str) -> Optional[tuple[str, Dict[str, Any]]]:
        for rnd in self.rounds.values():
            job = rnd["jobs"].get(job_id)
            if job is not None:
                return "round", job
        for audit in self.audits.values():
            job = audit["jobs"].get(job_id)
            if job is not None:
                return "audit", job
        return None

    def _refresh_round_status_locked(self, rid: str) -> None:
        rnd = self.rounds.get(rid)
        if rnd is None:
            return
        if all(j["status"] in ("succeeded", "failed") for j in rnd["jobs"].values()):
            rnd["status"] = "done"

    # ---------- 序列化与判定 ----------

    def _job_public(self, job: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": job["id"],
            "round_id": job["round_id"],
            "candidate_id": job["candidate_id"],
            "profile": job["profile"],
            "source_sha256": job["source_sha256"],
            "delay_seconds": job["delay_seconds"],
            "status": job["status"],
            "attempts": job["attempts"],
            "created_at": job["created_at"],
            "updated_at": job["updated_at"],
            "claimed_by": job["claimed_by"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "result": job["result"],
        }

    def candidate_verdict(self, rid: str, cid: str) -> Dict[str, Any]:
        """计算某一轮内某候选在双端的结论（只看本轮 job）。"""
        rnd = self.rounds.get(rid)
        if rnd is None:
            raise KeyError(rid)
        jobs = [j for j in rnd["jobs"].values() if j["candidate_id"] == cid]
        by_profile = {j["profile"]: j for j in jobs}
        reasons: List[str] = []
        downloadable = False
        both_done = len(jobs) == len(PROFILE_ORDER)
        for profile in PROFILE_ORDER:
            job = by_profile.get(profile)
            label = PROFILES[profile]["label"]
            if job is None:
                both_done = False
                reasons.append(f"{label}: 本轮缺少该环境的试跑任务")
                continue
            if job["status"] not in ("succeeded", "failed"):
                both_done = False
                continue
            res = job.get("result") or {}
            if job["status"] == "succeeded" and res.get("ok"):
                continue
            fr = res.get("failure_reasons") or [f"{label}: 试跑未通过"]
            reasons.extend(fr)
        if both_done and not reasons:
            state = "compatible"
            downloadable = True
        elif both_done:
            state = "incompatible"
        else:
            state = "running"
        return {
            "candidate_id": cid,
            "state": state,
            "downloadable": downloadable,
            "reasons": reasons,
            "profiles": {p: self._job_public(by_profile[p]) for p in PROFILE_ORDER if p in by_profile},
        }

    def round_public(self, rnd: Dict[str, Any]) -> Dict[str, Any]:
        jobs_pub = [self._job_public(j) for j in rnd["jobs"].values()]
        # 按候选顺序 + profile 顺序排列
        corder = {cid: i for i, cid in enumerate(rnd["candidate_ids"])}
        jobs_pub.sort(key=lambda j: (corder.get(j["candidate_id"], 99),
                                    PROFILE_ORDER.index(j["profile"])))
        verdicts = {cid: self.candidate_verdict(rnd["id"], cid) for cid in rnd["candidate_ids"]}
        terminal = sum(1 for j in rnd["jobs"].values() if j["status"] in ("succeeded", "failed"))
        passed = sum(1 for j in rnd["jobs"].values() if j["status"] == "succeeded")
        return {
            "id": rnd["id"],
            "created_at": rnd["created_at"],
            "status": rnd["status"],
            "candidate_ids": list(rnd["candidate_ids"]),
            "delays": rnd["delays"],
            "jobs": jobs_pub,
            "verdicts": verdicts,
            "counts": {
                "jobs_total": len(rnd["jobs"]),
                "terminal": terminal,
                "passed": passed,
                "failed": terminal - passed,
            },
        }

    def get_round(self, rid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            rnd = self.rounds.get(rid)
            return self.round_public(rnd) if rnd else None

    def list_rounds(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for rnd in sorted(self.rounds.values(), key=lambda r: r["created_ts"], reverse=True):
                pub = self.round_public(rnd)
                out.append({
                    "id": pub["id"],
                    "created_at": pub["created_at"],
                    "status": pub["status"],
                    "candidate_ids": pub["candidate_ids"],
                    "counts": pub["counts"],
                    "verdicts": {cid: v["state"] for cid, v in pub["verdicts"].items()},
                })
            return out

    # ---------- 样例核查 ----------

    def audit_catalog(self) -> Dict[str, Any]:
        """网页“样例核查入口”所需的静态信息：基线候选、内置样例、两个对照件。"""
        with self._lock:
            base = self.candidates.get(self.audit_baseline_id)
            controls = []
            for spec in AUDIT_CONTROLS:
                loaded = self.control_sources.get(spec["id"])
                controls.append({
                    "id": spec["id"],
                    "label": spec["label"],
                    "metric": spec["metric"],
                    "warn_threshold": spec["warn_threshold"],
                    "mutation": spec["mutation"],
                    "boundary_hint": spec["boundary_hint"],
                    "loaded": loaded is not None,
                    "source_sha256": (loaded or {}).get("source_sha256", ""),
                })
            return {
                "profile": AUDIT_PROFILE,
                "profile_label": PROFILES[AUDIT_PROFILE]["label"],
                "baseline": {
                    "candidate_id": self.audit_baseline_id,
                    "name": (base or {}).get("name", self.audit_baseline_id),
                    "version": (base or {}).get("version", ""),
                    "source_sha256": (base or {}).get("source_sha256", ""),
                    "loaded": base is not None,
                },
                "builtin_samples": (base or {}).get("samples", []),
                "controls": controls,
                "max_samples": AUDIT_MAX_SAMPLES,
            }

    def audit_catalog_public(self) -> Dict[str, Any]:
        """对外快照：不返回内置样例的完整输入（页面只需标题/预选，输入在执行时下发）。"""
        with self._lock:
            full = self.audit_catalog()
            return {
                **full,
                "builtin_samples": [
                    {"id": s.get("id", ""), "name": s.get("name", s.get("id", ""))}
                    for s in full["builtin_samples"]
                ],
            }

    def create_audit(self, sample_ids: List[str],
                     custom_sample: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """创建一个样例核查轮次（每个对照件一个 Debian 12 任务，各自编译稳定版+对照件）。

        sample_ids 为勾选的内置样例 id；custom_sample 为本轮补写的一条
        （输入、预期退出码、输出片段）。两者都必需至少一条。
        """
        with self._lock:
            base = self.candidates.get(self.audit_baseline_id)
            if base is None:
                raise KeyError(f"核查基线候选未加载: {self.audit_baseline_id}")
            missing_controls = [s["id"] for s in AUDIT_CONTROLS
                                if s["id"] not in self.control_sources]
            if missing_controls:
                raise ValueError(f"对照件源码未加载: {', '.join(missing_controls)}；"
                                 f"检查 {self.controls_dir}")

            builtin = {s["id"]: s for s in base.get("samples", [])}
            unknown = [sid for sid in sample_ids if sid not in builtin]
            if unknown:
                raise KeyError(f"未知内置样例: {', '.join(unknown)}")

            # 去重（保持勾选顺序）
            cases: List[Dict[str, Any]] = []
            seen = set()
            for sid in sample_ids:
                if sid in seen:
                    continue
                seen.add(sid)
                cases.append(dict(builtin[sid]))

            if custom_sample:
                case = self._build_custom_case(custom_sample, existing_ids={c["id"] for c in cases})
                cases.append(case)

            if not cases:
                raise ValueError("至少勾选一条内置样例或补写一条样例")
            if len(cases) > AUDIT_MAX_SAMPLES:
                raise ValueError(f"样例数量超过上限 {AUDIT_MAX_SAMPLES}")

            aid = "A-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
            now_ts = time.time()
            jobs: Dict[str, Dict[str, Any]] = {}
            # 每个对照件一个独立任务：某个对照件先跑完即可先显示它的结论，
            # 没有检出证据时只等“该项”结束，不被另一项阻塞。
            for spec in AUDIT_CONTROLS:
                jid = short_id("AJ", 10)
                jobs[jid] = {
                    "id": jid,
                    "round_id": aid,
                    "audit_id": aid,
                    "control_id": spec["id"],
                    "profile": AUDIT_PROFILE,
                    "status": "queued",
                    "attempts": 0,
                    "created_ts": now_ts,
                    "created_at": utc_now_iso(),
                    "updated_at": utc_now_iso(),
                    "claimed_by": None,
                    "claimed_at": None,
                    "started_at": None,
                    "finished_at": None,
                    "result": None,
                }
            audit = {
                "id": aid,
                "kind": "audit",
                "created_at": utc_now_iso(),
                "created_ts": now_ts,
                "status": "running",
                "profile": AUDIT_PROFILE,
                "baseline_id": self.audit_baseline_id,
                "samples": cases,
                "custom_added": bool(custom_sample),
                "control_ids": [s["id"] for s in AUDIT_CONTROLS],
                "jobs": jobs,
            }
            self.audits[aid] = audit
            self.current_audit_id = aid
            return self.audit_public(audit)

    def _build_custom_case(self, raw: Dict[str, Any],
                           existing_ids: set) -> Dict[str, Any]:
        """校验并规范化值班员补写的一条样例。"""
        text = str(raw.get("input", "") or "")
        if not text.strip():
            raise ValueError("补写样例的输入不能为空")
        if len(text.encode("utf-8")) > AUDIT_INPUT_MAX_BYTES:
            raise ValueError(f"补写样例输入超过 {AUDIT_INPUT_MAX_BYTES} 字节")
        try:
            rc = int(raw.get("rc", 0))
        except (TypeError, ValueError):
            raise ValueError("预期退出码必须是整数")
        if rc < 0 or rc > 255:
            raise ValueError("预期退出码应在 0–255 之间")

        def fragments(key: str) -> List[str]:
            val = raw.get(key, []) or []
            if isinstance(val, str):
                val = [val]
            out = [str(v) for v in val if str(v).strip()]
            for frag in out:
                if len(frag) > AUDIT_OUTPUT_FRAGMENT_MAX:
                    raise ValueError(f"输出片段过长（>{AUDIT_OUTPUT_FRAGMENT_MAX} 字符）")
            return out

        stdout_contains = fragments("stdout_contains")
        stderr_contains = fragments("stderr_contains")
        if not stdout_contains and not stderr_contains:
            raise ValueError("补写样例至少要填写一个输出片段（stdout 或 stderr）")

        base_id = str(raw.get("id") or "").strip() or "custom"
        base_id = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in base_id)[:32]
        sid = base_id
        n = 1
        while sid in existing_ids:
            n += 1
            sid = f"{base_id}-{n}"
        name = str(raw.get("name") or "").strip() or "值班员补写样例"
        return {
            "id": sid,
            "name": name,
            "custom": True,
            "input": text,
            "expect": {
                "rc": rc,
                "stdout_contains": stdout_contains,
                "stderr_contains": stderr_contains,
            },
        }

    def _audit_payload_locked(self, job: Dict[str, Any], worker_id: str) -> Dict[str, Any]:
        audit = self.audits[job["round_id"]]
        base = self.candidates[self.audit_baseline_id]
        spec = next(s for s in AUDIT_CONTROLS if s["id"] == job.get("control_id"))
        loaded = self.control_sources.get(spec["id"]) or {}
        control = {
            "id": spec["id"],
            "label": spec["label"],
            "metric": spec["metric"],
            "warn_threshold": spec["warn_threshold"],
            "mutation": spec["mutation"],
            "boundary_hint": spec["boundary_hint"],
            "source_file": loaded.get("source_file", "gw_inspect.c"),
            "source_code": loaded.get("source_code", ""),
        }
        return {
            "job_id": job["id"],
            "round_id": audit["id"],
            "audit_id": audit["id"],
            "kind": "audit",
            "control_id": spec["id"],
            "profile": audit["profile"],
            "delay_seconds": 0,
            "worker_id": worker_id,
            "baseline": {
                "id": base["id"],
                "name": base["name"],
                "version": base["version"],
                "source_file": base["source_file"],
                "source_code": base["source_code"],
                "cc": base["compile"]["cc"],
                "cflags": base["compile"]["cflags"],
                "ldflags": base["compile"]["ldflags"],
            },
            "controls": [control],
            "samples": audit["samples"],
        }

    def _audit_conclusions_locked(self, audit: Dict[str, Any]) -> Dict[str, Any]:
        jobs_by_control: Dict[str, Optional[Dict[str, Any]]] = {}
        for spec in AUDIT_CONTROLS:
            jobs_by_control[spec["id"]] = next(
                (j for j in audit["jobs"].values() if j.get("control_id") == spec["id"]),
                None,
            )
        return audit_judge.judge_audit(audit["samples"], AUDIT_CONTROLS, jobs_by_control)

    def _refresh_audit_status_locked(self, aid: str) -> None:
        audit = self.audits.get(aid)
        if audit is None:
            return
        jobs_terminal = all(j["status"] in ("succeeded", "failed") for j in audit["jobs"].values())
        conclusions = self._audit_conclusions_locked(audit)
        audit["status"] = audit_judge.audit_status(jobs_terminal, conclusions)

    def _audit_job_public(self, job: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": job["id"],
            "round_id": job["round_id"],
            "kind": "audit",
            "control_id": job.get("control_id"),
            "profile": job["profile"],
            "status": job["status"],
            "attempts": job["attempts"],
            "created_at": job["created_at"],
            "updated_at": job["updated_at"],
            "claimed_by": job["claimed_by"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
        }

    def _audit_job_brief_locked(self, job: Dict[str, Any]) -> Dict[str, Any]:
        """任务状态摘要：只给编译状态、GCC、计数，不放完整输出，避免快照膨胀。"""
        res = job.get("result") or {}
        ctrl_block = next((c for c in res.get("controls", []) or []
                           if c.get("id") == job.get("control_id")), None)
        compile_ok = None
        if ctrl_block is not None:
            compile_ok = bool((ctrl_block.get("compile") or {}).get("ok"))
        elif res.get("compile"):
            compile_ok = bool(res["compile"].get("ok"))
        return {
            "compile_ok": compile_ok,
            "baseline_compile_ok": bool((res.get("baseline") or {}).get("compile", {}).get("ok"))
            if res else None,
            "gcc": (res.get("gcc") or {}).get("version", ""),
            "failure_reasons": res.get("failure_reasons", []) if res else [],
        }

    def audit_public(self, audit: Dict[str, Any]) -> Dict[str, Any]:
        conclusions = self._audit_conclusions_locked(audit)
        jobs_terminal = all(j["status"] in ("succeeded", "failed")
                            for j in audit["jobs"].values())
        status = audit_judge.audit_status(jobs_terminal, conclusions)
        audit["status"] = status
        return {
            "id": audit["id"],
            "kind": "audit",
            "created_at": audit["created_at"],
            "status": status,
            "profile": audit["profile"],
            "profile_label": PROFILES[audit["profile"]]["label"],
            "baseline_id": audit["baseline_id"],
            "samples": audit["samples"],
            "sample_count": len(audit["samples"]),
            "custom_added": audit["custom_added"],
            "controls": conclusions["controls"],
            "conclusion": conclusions,
            "jobs": [
                {**self._audit_job_public(job), "brief": self._audit_job_brief_locked(job)}
                for job in audit["jobs"].values()
            ],
            "counts": {
                "samples": len(audit["samples"]),
                "controls": len(AUDIT_CONTROLS),
                "jobs_total": len(audit["jobs"]),
                "jobs_terminal": sum(1 for j in audit["jobs"].values()
                                     if j["status"] in ("succeeded", "failed")),
                "detected": conclusions["controls_detected"],
                "missed": conclusions["controls_missed"],
                "undetermined": conclusions["controls_undetermined"],
                "pending": conclusions["controls_pending"],
            },
        }

    def get_audit(self, aid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            audit = self.audits.get(aid)
            return self.audit_public(audit) if audit else None

    def list_audits(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for audit in sorted(self.audits.values(), key=lambda a: a["created_ts"], reverse=True):
                pub = self.audit_public(audit)
                out.append({
                    "id": pub["id"],
                    "created_at": pub["created_at"],
                    "status": pub["status"],
                    "sample_count": pub["sample_count"],
                    "custom_added": pub["custom_added"],
                    "counts": pub["counts"],
                    "conclusion": pub["conclusion"]["status"],
                })
            return out

    def state_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            current = None
            if self.current_round_id and self.current_round_id in self.rounds:
                current = self.round_public(self.rounds[self.current_round_id])
            current_audit = None
            if self.current_audit_id and self.current_audit_id in self.audits:
                current_audit = self.audit_public(self.audits[self.current_audit_id])
            return {
                "server_time": utc_now_iso(),
                "profiles": PROFILES,
                "candidates": self.list_candidates(),
                "workers": self.worker_snapshot(),
                "rounds": self.list_rounds(),
                "current_round_id": self.current_round_id,
                "current_round": current,
                "audit_catalog": self.audit_catalog_public(),
                "audits": self.list_audits(),
                "current_audit_id": self.current_audit_id,
                "current_audit": current_audit,
            }

    # ---------- 下载放行 ----------

    def verified_bundle(self, rid: str, cid: str) -> Dict[str, Any]:
        """仅当该 round×candidate 双端通过时返回打包所需材料，否则抛 PermissionError。"""
        with self._lock:
            if rid not in self.rounds:
                raise KeyError(rid)
            if cid not in self.candidates:
                raise KeyError(cid)
            verdict = self.candidate_verdict(rid, cid)
            if not verdict["downloadable"]:
                raise PermissionError(
                    f"候选 {cid} 在轮次 {rid} 中尚未同时通过 Debian 11 与 Debian 12 试跑"
                )
            c = self.candidates[cid]
            rnd = self.rounds[rid]
            jobs = {j["profile"]: j for j in rnd["jobs"].values() if j["candidate_id"] == cid}
            return {"candidate": c, "round": self.round_public(rnd), "jobs": jobs,
                    "verdict": verdict}


# 模块级单例（FastAPI 依赖中引用）
store = Store()
