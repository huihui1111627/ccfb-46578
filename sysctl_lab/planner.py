"""集群规划器: 从全部服务的参数需求生成整改方案。

输出三件事 (题目第 4 点):
  1. 放行名单改法 —— 按真实归属增删, 而不是拍脑袋
  2. 节点层统一设置 —— 全局参数只能在这一层满足; INHERIT 参数靠节点预置下发
  3. 专用节点搬迁 —— 同一全局参数需求值互相冲突的服务, 按值分组拆节点
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .classification import DANGEROUS, classify_truth, safe_allowlist
from .dataset import LEGACY_ALLOWLIST, NODES, NODE_PRESETS, SERVICES
from .engine import ContainerSpec
from .params import InitPolicy, REGISTRY, Scope, spec


@dataclass
class Plan:
    allowlist_add: list[str] = field(default_factory=list)
    allowlist_remove: list[str] = field(default_factory=list)
    recommended_allowlist: list[str] = field(default_factory=list)
    node_settings: dict[str, dict[str, str]] = field(default_factory=dict)
    relocations: list[dict] = field(default_factory=list)
    infeasible: list[dict] = field(default_factory=list)
    host_network_rules: list[dict] = field(default_factory=list)
    # (service, param) 已由节点层基线承接, 容器启动配置里应剥除
    node_covered: set[tuple[str, str]] = field(default_factory=set)
    rationale: list[str] = field(default_factory=list)


def _demands(c: ContainerSpec):
    for k, v in c.boot_sysctls.items():
        yield k, v, "boot"
    for k, v in c.runtime_sysctls.items():
        yield k, v, "runtime"


def build_plan() -> Plan:
    plan = Plan()
    truth_safe = safe_allowlist()

    # ------------------------------------------------ 1. 名单增删
    plan.allowlist_add = sorted(truth_safe - set(LEGACY_ALLOWLIST))
    plan.allowlist_remove = sorted(set(LEGACY_ALLOWLIST) - truth_safe)
    plan.recommended_allowlist = sorted(truth_safe)
    plan.rationale.append(
        f"旧名单 14 条: 补入 {len(plan.allowlist_add)} 个被漏放的命名空间级参数, "
        f"移除 {len(plan.allowlist_remove)} 个错放的全局/只读参数")

    # 收集需求
    node_scope_demands: dict[str, dict[str, list[ContainerSpec]]] = {}
    # node_scope_demands[param][value] = [services...]

    for c in SERVICES:
        verdict_host = {p.name: classify_truth(p, c) for p in REGISTRY.values()}
        for name, value, phase in _demands(c):
            p = spec(name)
            v = verdict_host[name]
            if not p.validator(value):
                plan.infeasible.append(
                    {"service": c.service_id, "param": name, "value": value,
                     "reason": "值非法或模块未加载 (EINVAL/ENOENT), 任何节点都无法满足"})
                continue
            if p.readonly:
                plan.infeasible.append(
                    {"service": c.service_id, "param": name, "value": value,
                     "reason": "内核只读, 需求本身不成立, 应从服务配置删除"})
                continue
            if v.cls == DANGEROUS and p.scope != Scope.NODE:
                # hostNetwork/hostIPC 容器写命名空间级参数 -> 调度层规则,
                # 需求收回到节点层 (在该节点 init 空间预置)
                plan.host_network_rules.append({
                    "service": c.service_id, "node": c.node,  # type: ignore[attr-defined]
                    "param": name, "value": value,
                    "rule": "host 网络/IPC 容器不得自行设置, 改为节点层统一设置或改用私有 netns"})
                plan.node_settings.setdefault(c.node, {})[name] = value  # type: ignore[attr-defined]
                plan.node_covered.add((c.service_id, name))
                continue
            if p.scope == Scope.NODE:
                node_scope_demands.setdefault(name, {}).setdefault(value, []).append(c)

    # ------------------------------------------------ 2. 全局参数: 节点层 + 拆节点
    def service_node(s: ContainerSpec) -> str:
        return s.node  # type: ignore[attr-defined]

    # 已被某种冲突值"认领"的节点, 同参数下一个节点只能承载一个值
    claimed: dict[str, dict[str, str]] = {}   # param -> node -> value
    # 节点当前负载 (用于把专用基线优先放到空一些的节点)
    load = {n: 0 for n in NODES}
    for s in SERVICES:
        load[service_node(s)] += 1

    for name, groups in sorted(node_scope_demands.items()):
        if len(groups) == 1:
            (value, svcs), = groups.items()
            # 优先复用服务当前所在节点; 多个节点都有时取负载最低的
            candidates = sorted({service_node(s) for s in svcs},
                                key=lambda n: (load[n], n))
            target = candidates[0]
            plan.node_settings.setdefault(target, {})[name] = value
            claimed.setdefault(name, {})[target] = value
            for s in svcs:
                plan.node_covered.add((s.service_id, name))
                cur = service_node(s)
                if cur != target:
                    plan.relocations.append({
                        "service": s.service_id, "from": cur, "to": target,
                        "param": name,
                        "reason": f"全局参数, 收敛到节点层基线 {name}={value}"})
            plan.rationale.append(
                f"{name} 需求一致 ({value}), 在 {target} 节点层统一设置")
        else:
            plan.rationale.append(
                f"{name} 存在 {len(groups)} 种互相冲突的需求值, 按值拆专用节点")
            ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            for value, svcs in ordered:
                # 已经在承载同值基线的节点 -> 原地满足
                home = next((n for n, v in claimed.get(name, {}).items()
                             if v == value), None)
                if home is None:
                    # 其次: 该参数还没认领过、且有该需求服务的节点
                    used = set(claimed.get(name, {}))
                    home = next((service_node(s) for s in svcs
                                 if service_node(s) not in used), None)
                if home is None:
                    # 最后: 找一台该参数未认领的最闲节点
                    used = set(claimed.get(name, {}))
                    free = sorted((n for n in NODES if n not in used),
                                  key=lambda n: (load[n], n))
                    home = free[0] if free else None
                if home is None:
                    for s in svcs:
                        plan.infeasible.append({
                            "service": s.service_id, "param": name,
                            "value": value,
                            "reason": "空闲节点不足, 无法为冲突值分配专用节点"})
                    continue
                plan.node_settings.setdefault(home, {})[name] = value
                claimed.setdefault(name, {})[home] = value
                for s in svcs:
                    plan.node_covered.add((s.service_id, name))
                    cur = service_node(s)
                    if cur != home:
                        plan.relocations.append({
                            "service": s.service_id, "from": cur, "to": home,
                            "param": name,
                            "reason": f"冲突值 {name}={value} 需专用节点"})

    # ------------------------------------------------ 3. INHERIT 特例
    # ping_group_range 需求要靠节点预置才能在容器创建时继承下去
    inherit_wanted: dict[str, list[ContainerSpec]] = {}
    for c in SERVICES:
        for name, value, _ in _demands(c):
            p = spec(name)
            if p.init_policy == InitPolicy.INHERIT and not p.readonly \
                    and p.validator(value):
                inherit_wanted.setdefault(f"{name}={value}", []).append(c)
    for key, svcs in inherit_wanted.items():
        name, value = key.split("=", 1)
        nodes_needed = sorted({s.node for s in svcs})  # type: ignore[attr-defined]
        for n in nodes_needed:
            plan.node_settings.setdefault(n, {})[name] = value
        plan.rationale.append(
            f"{name} 是 INHERIT 特例: 容器私有副本在创建时从节点快照继承, "
            f"必须在节点层预置 {value} ({', '.join(nodes_needed)})")

    # 合并已有预置 (不覆盖规划值, 仅记录哪些节点本来就有)
    for n, presets in NODE_PRESETS.items():
        for k, v in presets.items():
            plan.node_settings.setdefault(n, {}).setdefault(k, v)

    return plan
