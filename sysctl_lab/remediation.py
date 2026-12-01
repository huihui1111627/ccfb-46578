"""整改后复盘: 按 planner 的方案重建集群再跑一次, 验证指标变化。

整改动作
  - 全局参数需求从容器里剥除, 改由节点层在容器启动前预置
  - 冲突值服务搬迁到专用节点
  - host 网络/IPC 容器的越权需求收回到节点层
  - 非法/只读需求保留为"需人工改配置", 如实计入失败
"""
from __future__ import annotations


from .classification import safe_allowlist
from .dataset import SERVICES
from .engine import ContainerSpec, Node
from .planner import build_plan
from .scenario import RunResult, _compute_blast_radius


def run_remediated() -> tuple[RunResult, "object"]:
    plan = build_plan()

    # 服务 -> 最终落点
    relocate: dict[str, str] = {}
    for r in plan.relocations:
        # 同一服务可能出现多条, 最后一条即最终节点
        relocate[r["service"]] = r["to"]

    # 节点层要收走的 (service, param) 需求 (含原地满足、无需搬迁的)
    node_handled: set[tuple[str, str]] = set(plan.node_covered)
    for r in plan.relocations:
        node_handled.add((r["service"], r["param"]))
    for r in plan.host_network_rules:
        node_handled.add((r["service"], r["param"]))

    infeasible_keys = {(x["service"], x["param"]) for x in plan.infeasible}

    nodes: dict[str, Node] = {}
    from .dataset import NODES
    for n in NODES:
        nodes[n] = Node(n)
    # 顺序关键点: 节点层全部预置 *先于* 容器启动 (INHERIT 类靠这一步下发)
    for n, settings in plan.node_settings.items():
        for k, v in settings.items():
            nodes[n].node_set(k, v, source="node-baseline")

    res = RunResult(policy="remediated", nodes=nodes)

    for original in SERVICES:
        target = relocate.get(original.service_id, original.node)  # type: ignore[attr-defined]
        c = ContainerSpec(
            service_id=original.service_id, team=original.team,
            host_network=original.host_network, host_ipc=original.host_ipc,
            privileged=False)  # 整改同时收回特权 —— 全局写不再需要特权通道

        blocked_here: list[str] = []
        for name, value in original.boot_sysctls.items():
            if (c.service_id, name) in infeasible_keys:
                blocked_here.append(name)
                continue
            if (c.service_id, name) in node_handled:
                continue  # 已由节点层满足
            c.boot_sysctls[name] = value
        for name, value in original.runtime_sysctls.items():
            if (c.service_id, name) in infeasible_keys:
                blocked_here.append(name)
                continue
            if (c.service_id, name) in node_handled:
                continue
            c.runtime_sysctls[name] = value

        if blocked_here:
            for name in blocked_here:
                res.failed.append({
                    "service": c.service_id, "team": c.team, "node": target,
                    "param": name, "error": "CONFIG-FIX",
                    "detail": "非法值/只读参数, 需人工修正服务配置, 平台无法代满足"})
                res.denied_demands.append(
                    {"service": c.service_id, "param": name,
                     "phase": "boot", "error": "CONFIG-FIX"})
            continue

        cont = nodes[target].start_container(c, safe_allowlist())
        if not cont.started:
            for f in cont.failures:
                res.failed.append({"service": c.service_id, "team": c.team,
                                   "node": target, "param": f.param,
                                   "error": f.reason.value, "detail": f.detail})
        else:
            res.successful.append(c.service_id)
        for d in cont.denied:
            res.denied_demands.append(
                {"service": c.service_id, "param": d["param"],
                 "phase": "runtime", "error": d["error"]})

    _compute_blast_radius(res)
    return res, plan
