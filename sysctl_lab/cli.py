"""命令行入口: 控制台报告 / JSON 导出 / Web 控制台。"""
from __future__ import annotations

import argparse
import json
import sys

from .classification import confusion
from .dataset import LEGACY_ALLOWLIST
from .remediation import run_remediated
from .report import build_snapshot
from .scenario import ordering_demo, run_all
from .webapp import serve

POLICY_CN = {"legacy": "旧放行名单", "banall": "一刀切全禁",
             "truth": "真值安全名单", "remediated": "按方案整改后"}


def _line(c="-", n=78):
    print(c * n)


def text_report() -> None:
    runs = run_all()
    remediated, plan = run_remediated()
    conf = confusion(set(LEGACY_ALLOWLIST))

    _line("=")
    print("容器内核参数隔离仿真 —— 总览")
    _line("=")
    s = build_snapshot()
    m = s["meta"]
    print(f"参数 {m['n_params']} 个 | 服务 {m['n_services']} 个 | "
          f"节点 {m['n_nodes']} 台 | 旧名单 {m['n_legacy_allowlist']} 条 "
          f"-> 真值安全名单 {m['n_safe_allowlist']} 条")

    print("\n[1] 四种策略对比 (同一批服务)")
    _line()
    print(f"{'策略':<14}{'起不来':>8}{'被误伤':>8}{'未满足需求':>12}{'正常启动':>10}")
    for key in ("legacy", "banall", "truth", "remediated"):
        r = runs[key].metrics() if key in runs else remediated.metrics()
        print(f"{POLICY_CN[key]:<14}{r['failed_services']:>8}"
              f"{r['affected_services']:>8}{r['unmet_demands']:>12}"
              f"{r['started_ok']:>10}")

    print("\n[2] 平台朴素判断 vs 真实归属 —— 归类正确率")
    _line()
    mx = conf["matrix"]
    print(f"总参数 {conf['total']} 个, 判对 {conf['correct']} 个, "
          f"正确率 {mx['accuracy']:.1%}")
    print(f"  名单当安全、实际危险 (错放): {mx['naive_safe_truth_dangerous']}")
    print(f"  名单当安全、实际只读 (白放): {mx['naive_safe_truth_denied']}")
    print(f"  名单禁止、实际安全 (误杀):   {mx['naive_denied_truth_safe']}")
    print(f"  名单禁止、实际也确实不能改:  {mx['naive_denied_truth_denied']}")

    print("\n[3] 旧名单下的误伤事件 (谁改了谁的)")
    _line()
    if not runs["legacy"].affected:
        print("无")
    for a in runs["legacy"].affected:
        print(f"  节点 {a['node']}: {a['writer']} 写入 {a['param']}"
              f"={a['value']} -> {a['victim']} ({a['victim_team']}) 读到被改后的值")

    print("\n[4] 起不来的服务 (旧名单 vs 一刀切 vs 真值名单)")
    _line()
    for key in ("legacy", "banall", "truth"):
        failed = sorted({f["service"] for f in runs[key].failed})
        print(f"  {POLICY_CN[key]}: {len(failed)} 个 -> {', '.join(failed) or '无'}")

    print("\n[5] 节点先改 vs 先起容器 (时序差异)")
    _line()
    for row in ordering_demo():
        print(f"  {row['param']} ({row['init_policy']})")
        print(f"    节点先改, 容器看到: {row['node_first_container_sees']['value']}"
              f"  (来源 {row['node_first_container_sees']['source']})")
        print(f"    先起容器, 节点再改后容器看到: "
              f"{row['container_first_sees_after_node_change']['value']}"
              f"  (来源 {row['container_first_sees_after_node_change']['source']})")
        print(f"    两种顺序一致: {row['same_in_both_orders']}")

    print("\n[6] 整改方案")
    _line()
    print(f"  名单补入 {len(plan.allowlist_add)} 条, 移除 {len(plan.allowlist_remove)} 条")
    print("  移除: " + ", ".join(plan.allowlist_remove))
    print("  节点层统一设置:")
    for n, settings in sorted(plan.node_settings.items()):
        for k, v in settings.items():
            print(f"    {n}: {k} = {v}")
    print("  专用节点搬迁:")
    for r in plan.relocations:
        if r["from"] != r["to"]:
            print(f"    {r['service']}: {r['from']} -> {r['to']} ({r['reason']})")
    print("  无法满足、需人工改配置的需求:")
    for x in plan.infeasible:
        print(f"    {x['service']} {x['param']}={x['value']}: {x['reason']}")
    print("\n  方案依据:")
    for r in plan.rationale:
        print(f"    - {r}")
    _line("=")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="sysctl_lab",
                                     description="容器内核参数隔离分析与仿真")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("run", help="跑全部推演并打印文字报告 (默认)")
    sub.add_parser("json", help="导出全量 JSON 快照到 stdout")
    w = sub.add_parser("web", help="启动 Web 控制台")
    w.add_argument("--port", type=int, default=8000)
    sub.add_parser("order", help="只看节点先改/后改的时序演示")
    args = parser.parse_args(argv)

    if args.cmd == "web":
        serve(args.port)
    elif args.cmd == "json":
        json.dump(build_snapshot(), sys.stdout, ensure_ascii=False, indent=2)
        print()
    elif args.cmd == "order":
        for row in ordering_demo():
            print(json.dumps(row, ensure_ascii=False, indent=2))
    else:
        text_report()


if __name__ == "__main__":
    main()
