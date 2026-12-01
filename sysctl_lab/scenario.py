"""场景推演: 同一批服务在三种平台策略下分别跑一遍, 出对比指标。

策略
  legacy  旧放行名单 (错放全局参数 + 漏放安全参数)
  banall  一刀切: 名单清空, 容器启动期任何 --sysctl 都拒绝
  truth   按真实归属生成的安全名单 (全局需求留给规划器处理)

指标
  failed_services   起不来的服务数 (任一启动参数被拒即整体失败)
  affected_services 被别的服务误改影响的服务数
                      (自己看到的某个参数值来源是另一个 service)
  unmet_demands     被拒绝的参数需求条数 (含起不来的和运行期 EACCES 的)
  incidents         具体误伤事件 (谁写了哪个共享空间, 谁看到了)
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .classification import safe_allowlist
from .dataset import LEGACY_ALLOWLIST, NODE_PRESETS, NODES, SERVICES, by_node
from .engine import Node
from .params import REGISTRY, spec


@dataclass
class RunResult:
    policy: str
    nodes: dict[str, Node]
    failed: list[dict] = field(default_factory=list)
    affected: list[dict] = field(default_factory=list)
    denied_demands: list[dict] = field(default_factory=list)
    successful: list[str] = field(default_factory=list)

    @property
    def n_failed(self) -> int:
        return len({f["service"] for f in self.failed})

    @property
    def n_affected(self) -> int:
        return len({a["victim"] for a in self.affected})

    def metrics(self) -> dict:
        return {
            "policy": self.policy,
            "total_services": len(SERVICES),
            "failed_services": self.n_failed,
            "affected_services": self.n_affected,
            "unmet_demands": len(self.denied_demands),
            "started_ok": len(self.successful),
        }


def build_nodes() -> dict[str, Node]:
    nodes = {n: Node(n) for n in NODES}
    for n, presets in NODE_PRESETS.items():
        for k, v in presets.items():
            nodes[n].node_set(k, v, source="node-preset")
    return nodes


def run_policy(policy: str, allowlist: set[str]) -> RunResult:
    nodes = build_nodes()
    res = RunResult(policy=policy, nodes=nodes)

    for node_name in NODES:
        node = nodes[node_name]
        for c in by_node()[node_name]:
            cont = node.start_container(c, allowlist)
            if not cont.started:
                for f in cont.failures:
                    res.failed.append({"service": c.service_id, "team": c.team,
                                       "node": node_name, "param": f.param,
                                       "error": f.reason.value, "detail": f.detail})
                    res.denied_demands.append(
                        {"service": c.service_id, "param": f.param,
                         "phase": "boot", "error": f.reason.value})
            else:
                res.successful.append(c.service_id)
            for d in cont.denied:
                res.denied_demands.append(
                    {"service": c.service_id, "param": d["param"],
                     "phase": "runtime", "error": d["error"]})

    _compute_blast_radius(res)
    return res


def _compute_blast_radius(res: RunResult) -> None:
    """误伤判定: 容器视图里某参数的来源是 *另一个* 服务, 即被误改。

    私有命名空间的容器不可能命中 (写者只写得到自己的表);
    命中只发生在共享 init 空间的容器之间 (hostNetwork/hostIPC/特权全局写)。
    """
    for node in res.nodes.values():
        for cont in node.containers:
            if not cont.started:
                continue
            view = node.container_view(cont)
            for pname, entry in view.items():
                if not entry["source"].startswith("service:"):
                    continue
                writer = entry["source"].split(":", 1)[1]
                if writer == cont.spec.service_id:
                    continue
                res.affected.append({
                    "victim": cont.spec.service_id,
                    "victim_team": cont.spec.team,
                    "node": node.name,
                    "param": pname,
                    "writer": writer,
                    "namespace": entry["namespace"],
                    "value": entry["value"],
                })


def run_all() -> dict[str, RunResult]:
    return {
        "legacy": run_policy("legacy", set(LEGACY_ALLOWLIST)),
        "banall": run_policy("banall", set()),
        "truth": run_policy("truth", safe_allowlist()),
    }


# ------------------------------------------------------------ 时序演示
def ordering_demo() -> list[dict]:
    """节点先改再起容器 vs 先起容器再改节点, 三类参数各演示一次。

    RESET   (net.core.somaxconn): 两种顺序容器都只看到默认值 —— 节点改不进新 netns
    INHERIT (ping_group_range):  先改 -> 容器继承新值; 后改 -> 容器保留继承时的快照
    SHARED  (fs.file-max):       两种顺序容器都看到节点当前值 —— 根本没有私有副本
    """
    demo_params = [
        ("net.core.somaxconn", "16384"),
        ("net.ipv4.ping_group_range", "0 2000"),
        ("fs.file-max", "333333"),
    ]
    out = []
    for pname, val in demo_params:
        p = spec(pname)
        row: dict = {"param": pname, "scope": p.scope.value,
                     "init_policy": p.init_policy.value}

        # 顺序 A: 节点先改, 再起容器
        n_a = Node("order-a")
        n_a.node_set(pname, val, source="node-preset")
        c_a = n_a.start_container(
            _demo_spec("svc-order-a"), runtime_allowlist=set(REGISTRY))
        row["node_first_container_sees"] = n_a.container_view(c_a)[pname]
        row["node_first_node_value"] = n_a.node_read(pname).value

        # 顺序 B: 先起容器, 节点再改
        n_b = Node("order-b")
        c_b = n_b.start_container(
            _demo_spec("svc-order-b"), runtime_allowlist=set(REGISTRY))
        before = n_b.container_view(c_b)[pname]["value"]
        n_b.node_set(pname, val, source="node-preset")
        after = n_b.container_view(c_b)[pname]
        row["container_first_sees_before"] = before
        row["container_first_sees_after_node_change"] = after
        row["same_in_both_orders"] = (
            row["node_first_container_sees"]["value"] == after["value"])
        out.append(row)
    return out


def _demo_spec(sid: str):
    from .engine import ContainerSpec
    return ContainerSpec(service_id=sid, team="demo")
