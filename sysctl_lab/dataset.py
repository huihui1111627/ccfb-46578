"""测试数据集: 6 台节点 / 31 个服务 / 平台旧放行名单 / 节点层预置。

数据是手工设计的确定性场景 (不用随机), 每个事故形态都至少有一个服务对应:
  A. 私有 netns 调网络参数 —— 真安全
  B. hostNetwork 容器调 net.* —— 危险, 误伤同节点
  C. 非特权容器调全局参数 —— 内核直接 EACCES, 服务起不来
  D. 特权容器运行期改全局 —— 能成, 但全节点陪葬
  E. 非法值 / 未加载模块 —— EINVAL / ENOENT
  F. 只读参数 —— EACCES
  G. 全局参数需求冲突 —— 规划期要拆专用节点
  H. ping_group_range 继承特例 + 节点先改/后改的时序差异
"""
from __future__ import annotations


from .engine import ContainerSpec

NODES = [f"node-{i}" for i in range(1, 7)]

# 节点层预置 (在该节点任何容器启动前由运维写入 init 命名空间)
# 注意 net.* 写在节点上不会进新 netns (RESET), 只有 INHERIT 类才会带下去
NODE_PRESETS: dict[str, dict[str, str]] = {
    "node-1": {"fs.file-max": "1048576"},
    "node-2": {"net.ipv4.ping_group_range": "0 1000"},
    "node-4": {"net.core.somaxconn": "32768"},   # 教学点: 新容器仍然看到默认 4096
    "node-6": {"vm.max_map_count": "262144"},    # ES 类需求在节点层统一满足
}

# ---------------------------------------------------------------- 旧名单
# 平台现行放行名单: 14 条, 含 4 条错放 (3 个全局 + 1 个只读),
# 同时漏掉大量真安全的命名空间级参数。
LEGACY_ALLOWLIST = {
    "net.core.somaxconn",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_forward",
    "kernel.hostname",
    # ---- 以下 4 条是错放 ----
    "fs.file-max",            # 全局! 容器改 = 改整机
    "vm.max_map_count",       # 全局!
    "vm.swappiness",          # 全局!
    "kernel.osrelease",       # 只读! 写了必 EACCES
}


def S(service_id, team, node, host_network=False, host_ipc=False,
      privileged=False, boot=None, runtime=None) -> ContainerSpec:
    c = ContainerSpec(service_id=service_id, team=team,
                      host_network=host_network, host_ipc=host_ipc,
                      privileged=privileged)
    c.boot_sysctls = boot or {}
    c.runtime_sysctls = runtime or {}
    c.node = node            # type: ignore[attr-defined]  调度目标, 由 dataset 消费
    return c


SERVICES: list[ContainerSpec] = [
    # ---------------- node-1: 全局冲突 + host 网络误伤 ------------------
    S("svc-gateway", "team-edge", "node-1", host_network=True,
      boot={"net.core.somaxconn": "65535", "net.ipv4.tcp_tw_reuse": "1"}),
    S("svc-payments", "team-pay", "node-1",
      boot={"net.core.somaxconn": "8192",
            "net.ipv4.tcp_max_syn_backlog": "4096"}),
    S("svc-search", "team-search", "node-1",
      boot={"vm.max_map_count": "262144"}),                 # C: 全局, EACCES
    S("svc-db-primary", "team-data", "node-1",
      boot={"net.core.rmem_max": "16777216",
            "net.core.wmem_max": "16777216",
            "fs.file-max": "2097152"}),                     # C: 混了一个全局
    S("svc-priv-ops", "team-platform", "node-1", privileged=True,
      runtime={"fs.file-max": "524288", "vm.swappiness": "1"}),  # D: 能成, 全节点陪葬

    # ---------------- node-2: IPC / mqueue + 继承特例 -------------------
    S("svc-cache", "team-data", "node-2",
      boot={"net.core.somaxconn": "16384",
            "net.ipv4.tcp_keepalive_time": "300"}),
    S("svc-adapi", "team-ads", "node-2",
      boot={"net.core.somaxconn": "4096",
            "net.ipv4.tcp_tw_reuse": "1"}),
    S("svc-log-collector", "team-obs", "node-2", host_network=True,
      boot={"net.netfilter.nf_conntrack_max": "262144"}),  # B: host net 误伤
    S("svc-mq-broker", "team-mq", "node-2",
      boot={"kernel.msgmni": "6400", "fs.mqueue.msg_max": "64",
            "net.core.somaxconn": "32768"}),
    S("svc-shm-compute", "team-ml", "node-2",
      boot={"kernel.shmmax": "68719476736",
            "kernel.shmall": "4294967296"}),                # 安全, 但旧名单没有
    S("svc-readonly-check", "team-platform", "node-2",
      boot={"kernel.osrelease": "9.9.9"}),                  # F: 只读 EACCES

    # ---------------- node-3: 非法值 + 全局需求 -------------------------
    S("svc-web-front", "team-edge", "node-3",
      boot={"net.ipv4.tcp_tw_reuse": "1",
            "net.core.somaxconn": "8192",
            "net.ipv4.ip_local_port_range": "1024 65535"}),
    S("svc-auth", "team-identity", "node-3",
      boot={"net.ipv4.ip_unprivileged_port_start": "80",
            "net.ipv4.ping_group_range": "0 2147483647"}),
    S("svc-billing", "team-pay", "node-3",
      boot={"net.ipv4.tcp_rmem": "4096 87380 16777216",
            "net.ipv4.tcp_wmem": "4096 65536 16777216"}),
    S("svc-reco", "team-ml", "node-3",
      boot={"vm.swappiness": "10"}),                        # C: 全局 EACCES
    S("svc-inotify-agent", "team-obs", "node-3",
      boot={"fs.inotify.max_user_watches": "524288",        # 安全 (usrns)
            "fs.file-max": "2097152"}),                     # C: 全局混入
    S("svc-bad-tcpcc", "team-ads", "node-3",
      boot={"net.ipv4.tcp_congestion_control": "vegas"}),   # E: 模块未加载
    S("svc-bad-range", "team-ads", "node-3",
      boot={"net.ipv4.ip_local_port_range": "90000 1000"}), # E: EINVAL

    # ---------------- node-4: host 网络大户 + 运行期越权 ----------------
    S("svc-ingress", "team-edge", "node-4", host_network=True,
      boot={"net.core.somaxconn": "65535",
            "net.core.netdev_max_backlog": "250000"}),      # B
    S("svc-k8s-proxy", "team-platform", "node-4", host_network=True,
      boot={"net.ipv4.ip_forward": "1"}),                   # 合理的 host 网络需求
    S("svc-grpc", "team-platform", "node-4",
      boot={"net.core.somaxconn": "16384",
            "net.ipv4.tcp_keepalive_intvl": "30"}),
    S("svc-timeseries", "team-obs", "node-4",
      boot={"net.core.rmem_max": "33554432",
            "net.core.netdev_max_backlog": "5000"}),
    S("svc-runtime-escalator", "team-ads", "node-4",
      runtime={"net.core.somaxconn": "60000",               # 私有 ns: 安全, 能成
               "fs.file-max": "777777",                     # C: 运行期 EACCES
               "net.ipv4.tcp_congestion_control": "bbr"}),  # 运行期合法, 能成

    # ---------------- node-5: 常规业务 + host 网络 ----------------------
    S("svc-user-profile", "team-identity", "node-5",
      boot={"net.core.somaxconn": "8192",
            "kernel.threads-max": "200000"}),               # C: 全局混入
    S("svc-cdn-edge", "team-edge", "node-5", host_network=True,
      boot={"net.ipv4.tcp_tw_reuse": "1"}),                 # B
    S("svc-db-replica", "team-data", "node-5",
      boot={"net.core.rmem_max": "16777216",
            "net.core.wmem_max": "16777216",
            "net.core.somaxconn": "16384"}),
    S("svc-task-queue", "team-mq", "node-5",
      boot={"kernel.msgmax": "16384", "kernel.msgmnb": "32768"}),
    S("svc-socket-buf", "team-data", "node-5",
      boot={"net.ipv4.tcp_rmem": "8192 262144 8388608",
            "net.ipv4.tcp_wmem": "8192 262144 8388608",
            "net.core.optmem_max": "65536"}),

    # ---------------- node-6: 节点层统一满足 + 专用节点候选 -------------
    S("svc-model-server", "team-ml", "node-6",
      boot={"vm.max_map_count": "262144",                   # C: 但节点已预置 → 规划后可去掉
            "net.ipv4.tcp_keepalive_time": "600"}),
    S("svc-feature-store", "team-ml", "node-6",
      boot={"net.core.rmem_max": "16777216",
            "net.core.somaxconn": "16384"}),
    S("svc-notify", "team-comms", "node-6",
      boot={"net.unix.max_dgram_qlen": "1024",
            "kernel.hostname": "notify-0"}),                # UTS 私有, 安全
    S("svc-push", "team-comms", "node-6", host_network=True,
      boot={"net.netfilter.nf_conntrack_max": "131072"}),   # B
    S("svc-pid-worker", "team-platform", "node-6",
      boot={"kernel.pid_max": "131072",
            "fs.inotify.max_user_instances": "512"}),       # 都安全, 旧名单没有
]


def by_node() -> dict[str, list[ContainerSpec]]:
    out: dict[str, list[ContainerSpec]] = {n: [] for n in NODES}
    for c in SERVICES:
        out[c.node].append(c)  # type: ignore[attr-defined]
    return out


def all_demands() -> list[tuple[ContainerSpec, str, str, str]]:
    """(service, param, value, phase) 全量需求摊平。"""
    rows = []
    for c in SERVICES:
        for k, v in c.boot_sysctls.items():
            rows.append((c, k, v, "boot"))
        for k, v in c.runtime_sysctls.items():
            rows.append((c, k, v, "runtime"))
    return rows
