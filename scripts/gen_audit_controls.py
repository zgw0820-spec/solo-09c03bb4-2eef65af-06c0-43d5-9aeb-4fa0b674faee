#!/usr/bin/env python3
"""
gen_audit_controls.py — 生成“样例核查”用的两个告警边界对照件。

两个对照件都从稳定版 candidates/gw-inspect-v1-stable/gw_inspect.c 派生，
只改动一处告警条件（告警判定从“达到阈值” >= 改为“超过阈值” >）：

  * control-disk-warn-gt：磁盘 DISK_WARN=90 的告警条件 >= 改为 >
  * control-cpu-warn-gt ：CPU  CPU_WARN=85  的告警条件 >= 改为 >

生成结果提交在 controls/ 下，供网页服务加载并随核查任务下发给 Debian 12
工作器编译。脚本可重复执行；scripts/selfcheck.sh 会校验提交文件与生成结果一致。

用法:
  python3 scripts/gen_audit_controls.py          # 写文件
  python3 scripts/gen_audit_controls.py --check  # 只校验，不写
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_SOURCE = ROOT / "candidates" / "gw-inspect-v1-stable" / "gw_inspect.c"
OUT_DIR = ROOT / "controls"

BASE_ID = "gw-inspect-v1-stable"

CONTROLS = [
    {
        "id": "control-disk-warn-gt",
        "dir": "disk-warn-gt",
        "label": "磁盘 90% 告警边界对照件",
        "metric": "disk_pct",
        "macro": "DISK_WARN",
        "fail_macro": "DISK_FAIL",
        "warn_threshold": 90.0,
        "mutation": "磁盘告警条件由“达到 90% 即告警”（>=）改为“超过 90% 才告警”（>）",
        "boundary_hint": "覆盖边界：disk_pct 恰好 90.0 时是否告警",
    },
    {
        "id": "control-cpu-warn-gt",
        "dir": "cpu-warn-gt",
        "label": "CPU 85% 告警边界对照件",
        "metric": "cpu_pct",
        "macro": "CPU_WARN",
        "fail_macro": "CPU_FAIL",
        "warn_threshold": 85.0,
        "mutation": "CPU 告警条件由“达到 85% 即告警”（>=）改为“超过 85% 才告警”（>）",
        "boundary_hint": "覆盖边界：cpu_pct 恰好 85.0 时是否告警",
    },
]

HELPER_TEMPLATE = """\
/* 样例核查对照件（由 scripts/gen_audit_controls.py 自动生成）：
 * {metric} 的告警判定从 >= {warn:.0f} 改为 > {warn:.0f}，其余逻辑与稳定版一致。 */
static status_t classify_{metric_short}(double value)
{{
    if (value >= {fail}) {{
        return ST_FAIL;
    }}
    if (value > {warn}) {{
        return ST_WARN;
    }}
    return ST_OK;
}}
"""


def _metric_short(metric: str) -> str:
    return metric[:-4] if metric.endswith("_pct") else metric


def _build_control(base: str, spec: dict) -> str:
    metric = spec["metric"]
    call_anchor = (f"        status_t st = classify({metric}, {spec['macro']}, "
                   f"{spec['fail_macro']});")
    assert base.count(call_anchor) == 1, f"未找到唯一的 {metric} 调用点"
    call_new = f"        status_t st = classify_{_metric_short(metric)}({metric});"

    helper = HELPER_TEMPLATE.format(
        metric=metric,
        metric_short=_metric_short(metric),
        warn=spec["warn_threshold"],
        fail=spec["fail_macro"],
    )
    main_anchor = "\nint main(void)\n"
    assert base.count(main_anchor) == 1, "未找到唯一的 main 入口"

    id_anchor = f'#define CANDIDATE_ID   "{BASE_ID}"'
    assert base.count(id_anchor) == 1, "未找到唯一的 CANDIDATE_ID"
    id_new = f'#define CANDIDATE_ID   "{spec["id"]}"'

    ver_anchor = '#define CANDIDATE_VER  "1.0.0"'
    assert base.count(ver_anchor) == 1, "未找到唯一的 CANDIDATE_VER"
    ver_new = f'#define CANDIDATE_VER  "{spec["version"]}"'

    header_anchor = " * 版本: 1.0.0  (stable)"
    assert base.count(header_anchor) == 1, "未找到唯一头注释版本行"
    header_new = f" * 版本: {spec['version']}  ({spec['id']}, 样例核查对照件)"

    out = base.replace(call_anchor, call_new)
    out = out.replace(main_anchor, "\n" + helper + main_anchor)
    out = out.replace(id_anchor, id_new)
    out = out.replace(ver_anchor, ver_new)
    out = out.replace(header_anchor, header_new)
    return out


def build_all() -> list[tuple[Path, str]]:
    base = BASE_SOURCE.read_text(encoding="utf-8")
    results: list[tuple[Path, str]] = []
    for spec in CONTROLS:
        spec = dict(spec, version="1.0.0+audit-control")
        results.append((OUT_DIR / spec["dir"] / "gw_inspect.c", _build_control(base, spec)))
    return results


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    check_only = "--check" in argv
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bad = 0
    for path, text in build_all():
        if check_only:
            if not path.exists():
                print(f"缺少对照件: {path}")
                bad += 1
            elif path.read_text(encoding="utf-8") != text:
                print(f"对照件与稳定版生成结果不一致: {path}")
                bad += 1
            else:
                print(f"OK {path.relative_to(ROOT)}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"写入 {path.relative_to(ROOT)}")
    if check_only and bad:
        print("对照件校验失败：请重新运行 python3 scripts/gen_audit_controls.py")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
