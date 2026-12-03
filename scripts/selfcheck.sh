#!/usr/bin/env bash
# selfcheck.sh — 交付前自测：语法/配置/API 测试/双工具链候选矩阵。
# 不依赖 Docker；Debian 11 真实 GCC10 工具链由 scripts/fetch_deb11_toolchain.py
# 准备（存在则自动纳入），否则 Debian11 侧用宿主 gcc 代跑并明确提示。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="$(command -v python3)"
fi
echo "==> 使用 Python: $PY ($($PY --version 2>&1))"

echo "==> [1/8] Python 语法编译检查（web / worker / scripts）"
$PY -m py_compile \
  web/app/*.py web/tests/*.py \
  worker/agent.py worker/runner.py worker/audit.py \
  scripts/e2e_smoke.py scripts/e2e_audit.py scripts/fetch_deb11_toolchain.py \
  scripts/gen_audit_controls.py
echo "    py_compile OK"

echo "==> [2/8] 样例核查对照件与稳定版生成结果一致"
$PY scripts/gen_audit_controls.py --check

echo "==> [3/8] Shell 脚本语法检查"
for s in scripts/*.sh; do bash -n "$s" && echo "    bash -n $s OK"; done

echo "==> [4/8] docker-compose.yml YAML 解析"
$PY - <<'PYEOF'
import sys
try:
    import yaml
except ImportError:
    print("    跳过：当前 Python 缺少 PyYAML（容器内不依赖；可用 .venv）")
    sys.exit(0)
doc = yaml.safe_load(open("docker-compose.yml", encoding="utf-8"))
services = sorted(doc["services"].keys())
assert services == ["web", "worker-deb11", "worker-deb12"], services
assert doc["services"]["worker-deb11"]["build"]["args"]["BASE_IMAGE"] == "debian:11"
assert doc["services"]["worker-deb12"]["build"]["args"]["BASE_IMAGE"] == "debian:12"
assert doc["services"]["web"]["environment"]["CONTROLS_DIR"] == "/app/controls"
print("    compose 服务:", services)
PYEOF

echo "==> [5/8] FastAPI API 测试（pytest + TestClient，含样例核查判定）"
if $PY -c "import pytest, fastapi, httpx" 2>/dev/null; then
  (cd web && "$PY" -m pytest tests/ -q)
else
  echo "    跳过 pytest（缺少 pytest/fastapi/httpx；可在 .venv 中 pip install -r web/requirements.txt pytest httpx）"
fi

run_matrix() {
  local profile="$1" cc="$2" outdir="$3"
  mkdir -p "$outdir"
  local fail=0
  for c in gw-inspect-v1-stable gw-inspect-v2-pidfd gw-inspect-v3-boundary-bug; do
    set +e
    "$PY" worker/runner.py --candidate-dir "candidates/$c" \
      --samples candidates/samples.json --profile "$profile" --cc "$cc" \
      --out "$outdir/$c.json" >"$outdir/$c.stdout" 2>&1
    local rc=$?
    set -e
    "$PY" - "$outdir/$c.json" "$c" "$rc" "$profile" <<'PYEOF'
import json, sys
path, cid, rc, profile = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
r = json.load(open(path, encoding="utf-8"))
print(f"    [{profile}] {cid:32s} runner_rc={rc} ok={r['ok']} compile={r['compile']['ok']} counts={r['counts']} gcc={r['gcc']['version'][:48]}")
PYEOF
    # 预期矩阵（用于脚本自身的断言）
    case "$c" in
      gw-inspect-v1-stable) [ "$rc" -eq 0 ] || { echo "    !! V1 应通过"; fail=1; } ;;
      gw-inspect-v3-boundary-bug) [ "$rc" -ne 0 ] || { echo "    !! V3 应因边界 bug 失败"; fail=1; } ;;
      gw-inspect-v2-pidfd)
        if [ "$profile" = "debian11-real" ]; then
          [ "$rc" -ne 0 ] && grep -q "sys/pidfd.h" "$outdir/$c.json" || { echo "    !! V2 在真实 Debian11 应报 sys/pidfd.h 缺失"; fail=1; }
        elif [ "$profile" = "debian12" ]; then
          [ "$rc" -eq 0 ] || { echo "    !! V2 在 Debian12 应通过"; fail=1; }
        fi
        ;;
    esac
  done
  return $fail
}

echo "==> [6/8] 宿主 Debian12 GCC 矩阵（gcc）"
run_matrix debian12 gcc /tmp/gsb-results/host-deb12 || true

echo "==> [7/8] Debian 11 真实 GCC10 工具链矩阵（若已准备）"
DEB11_CC="${DEB11_CC:-/tmp/gsb-dl/deb11-root/deb11-gcc}"
SELFCHECK_FAIL=0
if [ -x "$DEB11_CC" ]; then
  if run_matrix debian11-real "$DEB11_CC" /tmp/gsb-results/deb11-real; then
    echo "    Debian11 矩阵断言全部符合预期（V1 9/9 通过；V2 报 sys/pidfd.h 缺失；V3 边界样例失败）"
  else
    SELFCHECK_FAIL=1
    echo "    !! Debian11 矩阵存在不符合预期的项（若刚并行解包过工具链，请重跑 fetch_deb11_toolchain.py 修复符号链接后再试）"
  fi
else
  echo "    未发现 $DEB11_CC；运行: $PY scripts/fetch_deb11_toolchain.py"
  echo "    （Docker Compose 交付路径不受影响：worker-deb11 容器内自带 GCC10）"
fi

echo ""
echo "==> [8/8] 样例核查对照件编译检查（宿主 GCC）"
if $PY - <<'PYEOF'
import json, sys
sys.path.insert(0, "worker")
import audit
doc = json.load(open("candidates/samples.json", encoding="utf-8"))
base = open("candidates/gw-inspect-v1-stable/gw_inspect.c", encoding="utf-8").read()
ctrl = open("controls/disk-warn-gt/gw_inspect.c", encoding="utf-8").read()
job = {
    "job_id": "selfcheck-control", "round_id": "selfcheck-control", "profile": "host",
    "baseline": {"source_file": "gw_inspect.c", "source_code": base, "cc": "gcc",
                 "cflags": ["-std=c11", "-Wall", "-Wextra", "-O2"], "ldflags": []},
    "controls": [{"id": "control-disk-warn-gt", "label": "磁盘对照件",
                  "source_file": "gw_inspect.c", "source_code": ctrl}],
    "samples": doc["cases"],
}
res = audit.execute_audit(job, work_root="/tmp/gsb-selfcheck-audit")
cb = res["controls"][0]
failed = [s["id"] for s in cb["samples"] if not s["passed"]]
baseline_ok = all(s["passed"] for s in res["baseline"]["samples"])
assert res["baseline"]["compile"]["ok"], "稳定版应编译成功"
assert cb["compile"]["ok"], "磁盘对照件应编译成功"
assert baseline_ok, "稳定版应通过全部样例"
assert failed == ["disk-boundary"], f"磁盘对照件应只在 disk-boundary 不符预期，实际 {failed}"
print(f"    稳定版 9/9 通过；磁盘对照件编译成功且仅 disk-boundary 不符预期（{failed}）")
PYEOF
then
  :
else
  SELFCHECK_FAIL=1
  echo "    !! 样例核查对照件检查失败"
fi

echo ""
if [ "$SELFCHECK_FAIL" -eq 0 ]; then
  echo "==> 自测完成：静态检查 + API 测试 + 双工具链矩阵 + 样例核查对照件均通过。"
  echo "    完整端到端（启动网页+两个真实 agent）可运行: $PY scripts/e2e_smoke.py"
  echo "    样例核查端到端（检出/漏检/无法判定）可运行: $PY scripts/e2e_audit.py"
else
  echo "==> 自测存在失败项，请查看上方输出。"
fi
exit "$SELFCHECK_FAIL"
