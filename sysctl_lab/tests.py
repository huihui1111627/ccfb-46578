"""核心内核语义的单元测试。"""
from __future__ import annotations

import unittest

from .classification import classify_truth, confusion, safe_allowlist
from .dataset import LEGACY_ALLOWLIST
from .engine import ContainerSpec, Node, WriteError
from .params import PARAMS, Scope, spec


def c(sid, **kw):
    return ContainerSpec(service_id=sid, team="t", **kw)


def start(node, spec, allowlist=()):
    return node.start_container(spec, runtime_allowlist=set(allowlist))


class TestNamespaceIsolation(unittest.TestCase):
    def test_private_netns_write_invisible_to_others(self):
        node = Node("n")
        a = start(node, c("a", boot_sysctls={"net.core.somaxconn": "8192"}),
                  ["net.core.somaxconn"])
        b = start(node, c("b"))
        self.assertTrue(a.started)
        self.assertEqual(node.container_view(a)["net.core.somaxconn"]["value"], "8192")
        # b 的私有 netns 仍然是默认值
        self.assertEqual(node.container_view(b)["net.core.somaxconn"]["value"], "4096")
        # 节点 init 空间也不受影响
        self.assertEqual(node.node_read("net.core.somaxconn").value, "4096")

    def test_host_network_write_hits_node(self):
        node = Node("n")
        # host 网络容器默认带 CAP_NET_ADMIN, 写共享 netns 被内核允许 —— 误伤就这么发生的
        h = start(node, c("h", host_network=True,
                          boot_sysctls={"net.core.somaxconn": "50000"}),
                  ["net.core.somaxconn"])
        self.assertTrue(h.started)
        self.assertEqual(node.node_read("net.core.somaxconn").value, "50000")
        # 后启动的 host 网络容器直接读到被改的节点值
        h2 = start(node, c("h2", host_network=True))
        self.assertEqual(
            node.container_view(h2)["net.core.somaxconn"]["source"], "service:h")

    def test_global_param_denied_unprivileged(self):
        node = Node("n")
        cont = start(node, c("s", boot_sysctls={"fs.file-max": "123"}),
                     ["fs.file-max"])  # 名单放了也没用, 内核照样拒
        self.assertFalse(cont.started)
        self.assertEqual(cont.failures[0].reason, WriteError.EACCES)
        self.assertEqual(node.node_read("fs.file-max").source, "default")

    def test_privileged_global_write_changes_node(self):
        node = Node("n")
        cont = start(node, c("p", privileged=True,
                             runtime_sysctls={"vm.swappiness": "1"}))
        self.assertTrue(cont.started)
        self.assertEqual(node.node_read("vm.swappiness").value, "1")
        self.assertEqual(node.node_read("vm.swappiness").source, "service:p")

    def test_readonly_always_denied(self):
        node = Node("n")
        cont = start(node, c("r", privileged=True,
                             boot_sysctls={"kernel.osrelease": "9.9"}),
                     ["kernel.osrelease"])
        self.assertFalse(cont.started)
        self.assertEqual(cont.failures[0].reason, WriteError.EACCES)

    def test_invalid_value_einval_blocks_whole_container(self):
        node = Node("n")
        cont = start(node, c("s", boot_sysctls={
            "net.core.somaxconn": "8192",
            "net.ipv4.ip_local_port_range": "90000 1000"}),
            ["net.core.somaxconn", "net.ipv4.ip_local_port_range"])
        self.assertFalse(cont.started)
        # 全有或全无: 合法的那条也不会被写入
        self.assertEqual(node.node_read("net.core.somaxconn").value, "4096")

    def test_boot_allowlist_gate(self):
        node = Node("n")
        cont = start(node, c("s", boot_sysctls={"kernel.shmmax": "1024"}))
        self.assertFalse(cont.started)
        self.assertEqual(cont.failures[0].reason, WriteError.EACCES)

    def test_runtime_write_bypasses_allowlist_but_not_kernel(self):
        node = Node("n")
        cont = start(node, c("s", runtime_sysctls={
            "net.core.somaxconn": "7777", "fs.file-max": "7777"}))
        self.assertTrue(cont.started)  # 运行期写不影响容器启动
        self.assertEqual(
            node.container_view(cont)["net.core.somaxconn"]["value"], "7777")
        self.assertEqual(cont.denied[0]["error"], "EACCES")

    def test_inherit_policy_copies_current_node_value(self):
        node = Node("n")
        node.node_set("net.ipv4.ping_group_range", "0 999")
        cont = start(node, c("s"))
        e = node.container_view(cont)["net.ipv4.ping_group_range"]
        self.assertEqual(e["value"], "0 999")
        self.assertTrue(e["source"].startswith("inherited:"))

    def test_reset_policy_ignores_node_value(self):
        node = Node("n")
        node.node_set("net.core.somaxconn", "32768")
        cont = start(node, c("s"))
        self.assertEqual(
            node.container_view(cont)["net.core.somaxconn"]["value"], "4096")

    def test_later_node_change_does_not_reach_existing_netns(self):
        node = Node("n")
        cont = start(node, c("s"))
        before = node.container_view(cont)["net.ipv4.ping_group_range"]["value"]
        node.node_set("net.ipv4.ping_group_range", "0 4242")
        after = node.container_view(cont)["net.ipv4.ping_group_range"]["value"]
        self.assertEqual(before, after)  # 继承是创建时快照, 不随节点变化

    def test_node_value_tracks_global_param_for_every_container(self):
        node = Node("n")
        cont = start(node, c("s"))
        node.node_set("fs.file-max", "555555")
        self.assertEqual(
            node.container_view(cont)["fs.file-max"]["value"], "555555")

    def test_ipcns_isolation(self):
        node = Node("n")
        a = start(node, c("a", boot_sysctls={"kernel.msgmni": "8000"}),
                  ["kernel.msgmni"])
        b = start(node, c("b"))
        self.assertEqual(node.container_view(a)["kernel.msgmni"]["value"], "8000")
        self.assertEqual(node.container_view(b)["kernel.msgmni"]["value"], "3200")


class TestClassification(unittest.TestCase):
    def test_three_classes_present(self):
        verdicts = [classify_truth(p) for p in PARAMS]
        classes = {v.cls for v in verdicts}
        self.assertEqual(classes, {"safe", "dangerous", "denied"})

    def test_net_param_flips_to_dangerous_under_host_network(self):
        p = spec("net.core.somaxconn")
        self.assertEqual(classify_truth(p).cls, "safe")
        self.assertEqual(
            classify_truth(p, c("h", host_network=True)).cls, "dangerous")

    def test_legacy_allowlist_contains_known_errors(self):
        conf = confusion(set(LEGACY_ALLOWLIST))["matrix"]
        self.assertGreaterEqual(conf["naive_safe_truth_dangerous"], 3)
        self.assertGreaterEqual(conf["naive_safe_truth_denied"], 1)
        self.assertGreaterEqual(conf["naive_denied_truth_safe"], 10)

    def test_safe_allowlist_excludes_all_node_params(self):
        for name in safe_allowlist():
            self.assertNotEqual(spec(name).scope, Scope.NODE)


class TestEndToEnd(unittest.TestCase):
    def test_policy_comparison_numbers(self):
        from .scenario import run_all
        runs = run_all()
        m = {k: r.metrics() for k, r in runs.items()}
        # 一刀切: 只要带启动参数的容器全部起不来, 且没有任何写入故无误伤
        self.assertEqual(m["banall"]["affected_services"], 0)
        self.assertGreater(m["banall"]["failed_services"], m["legacy"]["failed_services"])
        # 真值名单显著降低启动失败, 但 host 网络误伤仍在 (要靠规划器搬迁解决)
        self.assertLess(m["truth"]["failed_services"], m["legacy"]["failed_services"])
        self.assertGreater(m["truth"]["affected_services"], 0)

    def test_blast_radius_only_from_shared_or_privileged(self):
        from .scenario import run_all
        res = run_all()["legacy"]
        private = {
            c.spec.service_id for node in res.nodes.values() for c in node.containers
            if c.started and not c.spec.host_network
            and not c.spec.host_ipc and not c.spec.privileged}
        writers = {a["writer"] for a in res.affected}
        self.assertFalse(writers & private)

    def test_remediation_closes_all_incidents(self):
        from .remediation import run_remediated
        res, plan = run_remediated()
        self.assertEqual(res.n_affected, 0)
        # 只剩非法值/只读这类"需求本身不成立"的失败
        self.assertEqual({f["error"] for f in res.failed}, {"CONFIG-FIX"})
        # 规划声称节点层承接的需求, 容器视角确实读到节点基线值
        for node in res.nodes.values():
            for cont in node.containers:
                if not cont.started:
                    continue
                for sid, param in plan.node_covered:
                    if sid != cont.spec.service_id:
                        continue
                    base = plan.node_settings.get(node.name, {}).get(param)
                    if base is not None:
                        self.assertEqual(
                            node.container_view(cont)[param]["value"], base)

    def test_ordering_demo_flags_only_inherit_param(self):
        from .scenario import ordering_demo
        rows = {r["param"]: r for r in ordering_demo()}
        self.assertTrue(rows["net.core.somaxconn"]["same_in_both_orders"])
        self.assertTrue(rows["fs.file-max"]["same_in_both_orders"])
        self.assertFalse(rows["net.ipv4.ping_group_range"]["same_in_both_orders"])


if __name__ == "__main__":
    unittest.main()
