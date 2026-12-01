"""汇总推演结果 -> JSON 快照 (供页面和控制台报告共用)。"""
from __future__ import annotations


from .classification import classify_naive, classify_truth, confusion, safe_allowlist
from .dataset import LEGACY_ALLOWLIST, NODE_PRESETS, NODES, SERVICES
from .params import PARAMS, REGISTRY
from .remediation import run_remediated
from .scenario import ordering_demo, run_all


def _node_dump(node) -> dict:
    containers = []
    for cont in node.containers:
        view = node.container_view(cont) if cont.started else {}
        containers.append({
            "service": cont.spec.service_id,
            "team": cont.spec.team,
            "started": cont.started,
            "host_network": cont.spec.host_network,
            "host_ipc": cont.spec.host_ipc,
            "privileged": cont.spec.privileged,
            "failures": [{"param": f.param, "error": f.reason.value,
                          "detail": f.detail} for f in cont.failures],
            "denied": cont.denied,
            "applied": cont.applied,
            "view": view,
        })
    params = {}
    for name, p in REGISTRY.items():
        e = node.init_ns[p.scope].read(name)
        params[name] = {"value": e.value, "source": e.source,
                        "tick": e.tick, "history": e.history}
    return {"name": node.name, "presets": NODE_PRESETS.get(node.name, {}),
            "params": params, "containers": containers,
            "events": node.events}


def build_snapshot() -> dict:
    runs = run_all()
    remediated, plan = run_remediated()
    order = ordering_demo()
    conf = confusion(set(LEGACY_ALLOWLIST))

    policy_metrics = {k: r.metrics() for k, r in runs.items()}
    policy_metrics["remediated"] = remediated.metrics()

    param_cards = []
    for p in PARAMS:
        t = classify_truth(p)
        n = classify_naive(set(LEGACY_ALLOWLIST), p)
        param_cards.append({
            "name": p.name, "group": p.group, "scope": p.scope.value,
            "init_policy": p.init_policy.value, "readonly": p.readonly,
            "effect": p.effect.value, "default": p.default, "note": p.note,
            "truth_class": t.cls, "truth_why": t.why,
            "naive_class": n.cls, "naive_why": n.why,
            "in_legacy_allowlist": p.name in LEGACY_ALLOWLIST,
        })

    nodes_dump = {}
    for policy, res in runs.items():
        nodes_dump[policy] = [_node_dump(n) for n in res.nodes.values()]
    nodes_dump["remediated"] = [_node_dump(n) for n in remediated.nodes.values()]

    incidents = []
    for policy, res in runs.items():
        incidents.extend([{"policy": policy, **a} for a in res.affected])

    return {
        "meta": {
            "n_params": len(PARAMS),
            "n_services": len(SERVICES),
            "n_nodes": len(NODES),
            "n_legacy_allowlist": len(LEGACY_ALLOWLIST),
            "n_safe_allowlist": len(safe_allowlist()),
        },
        "params": param_cards,
        "services": [{"id": c.service_id, "team": c.team,
                      "node": c.node,  # type: ignore[attr-defined]
                      "host_network": c.host_network, "host_ipc": c.host_ipc,
                      "privileged": c.privileged,
                      "boot": c.boot_sysctls, "runtime": c.runtime_sysctls}
                     for c in SERVICES],
        "legacy_allowlist": sorted(LEGACY_ALLOWLIST),
        "classification": conf,
        "policy_metrics": policy_metrics,
        "incidents": incidents,
        "failures": {policy: res.failed for policy, res in runs.items()} |
                    {"remediated": remediated.failed},
        "denied_demands": {policy: res.denied_demands
                           for policy, res in runs.items()} |
                          {"remediated": remediated.denied_demands},
        "ordering_demo": order,
        "plan": {
            "allowlist_add": plan.allowlist_add,
            "allowlist_remove": plan.allowlist_remove,
            "recommended_allowlist": plan.recommended_allowlist,
            "node_settings": plan.node_settings,
            "relocations": plan.relocations,
            "host_network_rules": plan.host_network_rules,
            "node_covered": sorted(plan.node_covered),
            "infeasible": plan.infeasible,
            "rationale": plan.rationale,
        },
        "nodes": nodes_dump,
    }
