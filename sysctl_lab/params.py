"""内核参数注册表 —— 仿真的"事实基础"。

每个参数记录真实内核语义:
  scope       归属空间 (真实归属, 与平台名单无关)
  init_policy 新命名空间创建时初始值从哪来
  readonly    容器内是否只读 (非特权/无 CAP_SYS_ADMIN 时写不了)
  effect      改动的作用对象 (仅影响之后新建的 socket, 还是立即全局生效)
  validator   值的合法性 (仿真内核的 EINVAL)

真实内核规则依据 (Linux 4.x/5.x/6.x):
  net.*               -> net_namespace, 新 netns 多数恢复编译期默认值;
                         少数 (ping_group_range) 从创建者的 netns 继承
  kernel.shm*/msg*    -> ipc_namespace, 新 ipcns 恢复默认值
  kernel.hostname     -> uts_namespace
  fs.inotify.*        -> user_namespace
  kernel.pid_max      -> pid_namespace
  fs.file-max/vm.*/kernel.threads-max 等 -> 整机一份
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable


class Scope(str, Enum):
    NETNS = "netns"          # 每个网络命名空间一份
    IPCNS = "ipcns"          # 每个 IPC 命名空间一份
    UTSNS = "utsns"          # 每个 UTS 命名空间一份
    PIDNS = "pidns"          # 每个 PID 命名空间一份
    USRNS = "usrns"          # 每个用户命名空间一份
    NODE = "node"            # 整台机器共用一份 (init 命名空间)


class InitPolicy(str, Enum):
    RESET = "reset"          # 新空间 = 内核编译期默认值
    INHERIT = "inherit"      # 新空间 = 从创建者所在空间当前值继承
    SHARED = "shared"        # 没有独立副本, 永远看到节点那份


class Effect(str, Enum):
    NEW_SOCKETS = "new_sockets_only"   # 只影响之后新建的 socket / 连接
    IMMEDIATE = "immediate"            # 立即生效 (计数/开关类)
    NEW_OBJECTS = "new_objects_only"   # 只影响之后新建的 IPC 对象等
    STATIC = "static"                  # 标识类, 改了也没运行时效果


def _int_range(lo: int, hi: int) -> Callable[[str], bool]:
    def ok(v: str) -> bool:
        try:
            return lo <= int(v) <= hi
        except ValueError:
            return False
    return ok


def _any_int(v: str) -> bool:
    try:
        int(v)
        return True
    except ValueError:
        return False


def _bitmask(v: str) -> bool:
    try:
        int(v, 0)
        return True
    except ValueError:
        return False


def _tcp_allowed_cong(v: str) -> bool:
    # 仿真: 节点只加载了 cubic / reno / bbr 三个拥塞控制模块
    return v in ("cubic", "reno", "bbr")


def _ping_range(v: str) -> bool:
    parts = v.split()
    if len(parts) != 2:
        return False
    try:
        lo, hi = int(parts[0]), int(parts[1])
        return 0 <= lo <= hi <= 2**31 - 1
    except ValueError:
        return False


@dataclass(frozen=True)
class ParamSpec:
    name: str
    scope: Scope
    init_policy: InitPolicy
    default: str
    readonly: bool
    effect: Effect
    validator: Callable[[str], bool]
    note: str
    group: str  # 网络缓冲 / 连接队列 / 文件句柄 / 其它


# ---------------------------------------------------------------- 注册表
# 48 个参数, 默认值取主流发行版 / 内核常见值 (仿真用途, 数值只用于演算)
PARAMS: list[ParamSpec] = [
    # ---------------- netns: 每容器一份 (独立 netns 时只影响自己) ------
    ParamSpec("net.core.rmem_default", Scope.NETNS, InitPolicy.RESET,
              "212992", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "默认接收缓冲, 对新 socket 生效", "网络缓冲"),
    ParamSpec("net.core.wmem_default", Scope.NETNS, InitPolicy.RESET,
              "212992", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "默认发送缓冲, 对新 socket 生效", "网络缓冲"),
    ParamSpec("net.core.rmem_max", Scope.NETNS, InitPolicy.RESET,
              "212992", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "接收缓冲上限, 对新 socket 生效", "网络缓冲"),
    ParamSpec("net.core.wmem_max", Scope.NETNS, InitPolicy.RESET,
              "212992", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "发送缓冲上限, 对新 socket 生效", "网络缓冲"),
    ParamSpec("net.core.netdev_max_backlog", Scope.NETNS, InitPolicy.RESET,
              "1000", False, Effect.IMMEDIATE, _int_range(0, 2**31 - 1),
              "网卡收包队列长度", "连接队列"),
    ParamSpec("net.core.somaxconn", Scope.NETNS, InitPolicy.RESET,
              "4096", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "listen() 全连接队列上限, 只影响之后的 listener", "连接队列"),
    ParamSpec("net.core.optmem_max", Scope.NETNS, InitPolicy.RESET,
              "20480", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "socket 附加选项缓冲上限", "网络缓冲"),
    ParamSpec("net.ipv4.tcp_rmem", Scope.NETNS, InitPolicy.RESET,
              "4096 131072 6291456", False, Effect.NEW_SOCKETS,
              lambda v: len(v.split()) == 3 and all(_any_int(x) for x in v.split()),
              "TCP 接收缓冲 min/default/max", "网络缓冲"),
    ParamSpec("net.ipv4.tcp_wmem", Scope.NETNS, InitPolicy.RESET,
              "4096 16384 4194304", False, Effect.NEW_SOCKETS,
              lambda v: len(v.split()) == 3 and all(_any_int(x) for x in v.split()),
              "TCP 发送缓冲 min/default/max", "网络缓冲"),
    ParamSpec("net.ipv4.tcp_max_syn_backlog", Scope.NETNS, InitPolicy.RESET,
              "1024", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "SYN 半连接队列长度", "连接队列"),
    ParamSpec("net.ipv4.tcp_tw_reuse", Scope.NETNS, InitPolicy.RESET,
              "2", False, Effect.IMMEDIATE, _int_range(0, 2),
              "复用 TIME_WAIT 套接字", "连接队列"),
    ParamSpec("net.ipv4.tcp_fin_timeout", Scope.NETNS, InitPolicy.RESET,
              "60", False, Effect.IMMEDIATE, _int_range(1, 2**31 - 1),
              "FIN-WAIT-2 超时秒数", "连接队列"),
    ParamSpec("net.ipv4.tcp_keepalive_time", Scope.NETNS, InitPolicy.RESET,
              "7200", False, Effect.NEW_SOCKETS, _int_range(1, 2**31 - 1),
              "keepalive 探测起始时间, 对新连接生效", "连接队列"),
    ParamSpec("net.ipv4.tcp_keepalive_intvl", Scope.NETNS, InitPolicy.RESET,
              "75", False, Effect.NEW_SOCKETS, _int_range(1, 2**31 - 1),
              "keepalive 探测间隔, 对新连接生效", "连接队列"),
    ParamSpec("net.ipv4.tcp_keepalive_probes", Scope.NETNS, InitPolicy.RESET,
              "9", False, Effect.NEW_SOCKETS, _int_range(1, 2**31 - 1),
              "keepalive 探测次数, 对新连接生效", "连接队列"),
    ParamSpec("net.ipv4.tcp_syncookies", Scope.NETNS, InitPolicy.RESET,
              "1", False, Effect.IMMEDIATE, _int_range(0, 2),
              "SYN cookie 开关", "连接队列"),
    ParamSpec("net.ipv4.tcp_mtu_probing", Scope.NETNS, InitPolicy.RESET,
              "0", False, Effect.NEW_SOCKETS, _int_range(0, 2),
              "MTU 探测, 对新连接生效", "其它"),
    ParamSpec("net.ipv4.ip_local_port_range", Scope.NETNS, InitPolicy.RESET,
              "32768 60999", False, Effect.NEW_SOCKETS,
              lambda v: (len(v.split()) == 2
                         and all(_any_int(x) for x in v.split())
                         and int(v.split()[0]) <= int(v.split()[1])
                         and 0 <= int(v.split()[0]) <= 65535
                         and 0 <= int(v.split()[1]) <= 65535),
              "本地临时端口范围, 对新连接生效", "连接队列"),
    ParamSpec("net.ipv4.ip_local_reserved_ports", Scope.NETNS, InitPolicy.RESET,
              "", False, Effect.IMMEDIATE,
              lambda v: all(_any_int(x) for x in v.replace(",", " ").split()),
              "保留端口列表", "连接队列"),
    ParamSpec("net.ipv4.ip_unprivileged_port_start", Scope.NETNS, InitPolicy.RESET,
              "1024", False, Effect.NEW_SOCKETS, _int_range(0, 65535),
              "非特权端口起点", "连接队列"),
    ParamSpec("net.ipv4.ping_group_range", Scope.NETNS, InitPolicy.INHERIT,
              "1 0", False, Effect.IMMEDIATE, _ping_range,
              "特例: 新 netns 从创建者 netns 继承, 而非恢复默认", "其它"),
    ParamSpec("net.ipv4.ip_forward", Scope.NETNS, InitPolicy.RESET,
              "0", False, Effect.IMMEDIATE, _int_range(0, 1),
              "IP 转发开关", "其它"),
    ParamSpec("net.ipv4.conf.all.forwarding", Scope.NETNS, InitPolicy.RESET,
              "0", False, Effect.IMMEDIATE, _int_range(0, 1),
              "转发开关 (per-netns, 含 all/lo 接口)", "其它"),
    ParamSpec("net.netfilter.nf_conntrack_max", Scope.NETNS, InitPolicy.RESET,
              "65536", False, Effect.IMMEDIATE, _int_range(0, 2**31 - 1),
              "连接跟踪表上限 (每个 netns 独立计数)", "连接队列"),
    ParamSpec("net.unix.max_dgram_qlen", Scope.NETNS, InitPolicy.RESET,
              "512", False, Effect.NEW_SOCKETS, _int_range(0, 2**31 - 1),
              "UNIX 域数据报队列长度", "连接队列"),
    ParamSpec("net.ipv4.tcp_congestion_control", Scope.NETNS, InitPolicy.RESET,
              "cubic", False, Effect.NEW_SOCKETS, _tcp_allowed_cong,
              "拥塞控制算法, 只能选节点已加载模块 (否则 ENOENT)", "其它"),

    # ---------------- ipcns: 每容器一份, 新空间恢复默认 -----------------
    ParamSpec("kernel.shmmax", Scope.IPCNS, InitPolicy.RESET,
              "18446744073692774399", False, Effect.NEW_OBJECTS, _any_int,
              "单段共享内存上限", "IPC"),
    ParamSpec("kernel.shmmni", Scope.IPCNS, InitPolicy.RESET,
              "4096", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "共享内存段数量上限", "IPC"),
    ParamSpec("kernel.shmall", Scope.IPCNS, InitPolicy.RESET,
              "18446744073692774399", False, Effect.NEW_OBJECTS, _any_int,
              "共享内存总页数", "IPC"),
    ParamSpec("kernel.shm_rmid_forced", Scope.IPCNS, InitPolicy.RESET,
              "0", False, Effect.IMMEDIATE, _int_range(0, 1),
              "强制标记删除的共享内存", "IPC"),
    ParamSpec("kernel.msgmax", Scope.IPCNS, InitPolicy.RESET,
              "8192", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "单条消息最大字节", "IPC"),
    ParamSpec("kernel.msgmni", Scope.IPCNS, InitPolicy.RESET,
              "3200", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "消息队列数量上限", "IPC"),
    ParamSpec("kernel.msgmnb", Scope.IPCNS, InitPolicy.RESET,
              "16384", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "单个消息队列字节上限", "IPC"),
    ParamSpec("fs.mqueue.msg_max", Scope.IPCNS, InitPolicy.RESET,
              "10", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "POSIX 消息队列每队列消息数", "IPC"),
    ParamSpec("fs.mqueue.msgsize_max", Scope.IPCNS, InitPolicy.RESET,
              "8192", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "POSIX 消息单条最大字节", "IPC"),
    ParamSpec("fs.mqueue.queues_max", Scope.IPCNS, InitPolicy.RESET,
              "256", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "POSIX 消息队列数量上限", "IPC"),

    # ---------------- utsns / pidns / usrns ---------------------------
    ParamSpec("kernel.hostname", Scope.UTSNS, InitPolicy.RESET,
              "", False, Effect.IMMEDIATE, lambda v: len(v) <= 64,
              "UTS 命名空间主机名", "其它"),
    ParamSpec("kernel.domainname", Scope.UTSNS, InitPolicy.RESET,
              "(none)", False, Effect.IMMEDIATE, lambda v: len(v) <= 64,
              "UTS 命名空间域名", "其它"),
    ParamSpec("kernel.pid_max", Scope.PIDNS, InitPolicy.RESET,
              "32768", False, Effect.NEW_OBJECTS, _int_range(301, 4194304),
              "PID 命名空间 PID 上限 (嵌套 ns 还受父 ns 约束)", "其它"),
    ParamSpec("fs.inotify.max_user_instances", Scope.USRNS, InitPolicy.RESET,
              "128", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "每用户 inotify 实例数 (按 user namespace 计数)", "文件句柄"),
    ParamSpec("fs.inotify.max_user_watches", Scope.USRNS, InitPolicy.RESET,
              "65536", False, Effect.NEW_OBJECTS, _int_range(1, 2**31 - 1),
              "每用户 watch 数 (按 user namespace 计数)", "文件句柄"),

    # ---------------- node: 整机一份, 容器里改 = 改节点 ----------------
    ParamSpec("fs.file-max", Scope.NODE, InitPolicy.SHARED,
              "9223372036854775807", False, Effect.IMMEDIATE, _any_int,
              "整机打开文件数上限, 全局唯一一份", "文件句柄"),
    ParamSpec("fs.nr_open", Scope.NODE, InitPolicy.SHARED,
              "1048576", False, Effect.IMMEDIATE, _int_range(0, 2**31 - 1),
              "单进程文件句柄上限, 全局", "文件句柄"),
    ParamSpec("vm.max_map_count", Scope.NODE, InitPolicy.SHARED,
              "65530", False, Effect.IMMEDIATE, _int_range(1, 2**31 - 1),
              "每进程 VMA 数上限, 全局 (ES 等必须在节点层调)", "内存"),
    ParamSpec("vm.swappiness", Scope.NODE, InitPolicy.SHARED,
              "60", False, Effect.IMMEDIATE, _int_range(0, 200),
              "换页倾向, 全局", "内存"),
    ParamSpec("vm.overcommit_memory", Scope.NODE, InitPolicy.SHARED,
              "0", False, Effect.IMMEDIATE, _int_range(0, 2),
              "内存超发策略, 全局", "内存"),
    ParamSpec("kernel.threads-max", Scope.NODE, InitPolicy.SHARED,
              "127084", False, Effect.IMMEDIATE, _int_range(1, 2**31 - 1),
              "整机线程数上限, 全局", "其它"),
    ParamSpec("kernel.panic", Scope.NODE, InitPolicy.SHARED,
              "0", False, Effect.IMMEDIATE, _int_range(0, 2**31 - 1),
              "panic 后等待秒数, 全局", "其它"),

    # ---------------- node + 只读: 容器里根本改不了 --------------------
    ParamSpec("kernel.osrelease", Scope.NODE, InitPolicy.SHARED,
              "6.6.0-sim", True, Effect.STATIC, lambda v: True,
              "内核版本号, 只读", "只读"),
    ParamSpec("kernel.version", Scope.NODE, InitPolicy.SHARED,
              "#1 SMP simulated", True, Effect.STATIC, lambda v: True,
              "内核编译版本, 只读", "只读"),
    ParamSpec("kernel.ostype", Scope.NODE, InitPolicy.SHARED,
              "Linux", True, Effect.STATIC, lambda v: True,
              "系统类型, 只读", "只读"),
]

REGISTRY: dict[str, ParamSpec] = {p.name: p for p in PARAMS}

NAMESPACED_SCOPES = {Scope.NETNS, Scope.IPCNS, Scope.UTSNS, Scope.PIDNS, Scope.USRNS}


def spec(name: str) -> ParamSpec:
    if name not in REGISTRY:
        raise KeyError(f"未知内核参数: {name}")
    return REGISTRY[name]
