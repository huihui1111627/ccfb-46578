"""仿真引擎: 节点内核 + 各类隔离空间 + 容器运行时。

真实内核行为建模要点
--------------------
1. 每个命名空间对象持有自己那份 sysctl 表; 节点本身是 init 命名空间。
2. 新建命名空间时:
     RESET   -> 内核编译期默认值
     INHERIT -> 从创建者所在空间的 *当前* 值拷贝 (目前只有 ping_group_range)
     SHARED  -> 不建副本, 所有读写直接落到节点 (node 级参数)
3. host 网络/IPC 的容器共享节点空间, 写 net.* 就是写节点。
4. node 级参数的写权限要 CAP_SYS_ADMIN / 特权; readonly 参数任何容器都改不了。
5. 运行时放行名单在容器 *创建期* 检查 (--sysctl 白名单), 名单外的直接拒绝创建;
   容器起来之后运行时内部再写, 走的是内核权限检查, 绕过名单 —— 真实事故链就靠这条。
6. 每次写入都记值来源 (provenance), 可回答"这个值最后是谁写的、谁能看到"。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .params import InitPolicy, ParamSpec, REGISTRY, Scope, spec


class WriteError(str, Enum):
    EACCES = "EACCES"      # 权限不够 (非特权写全局/只读)
    EINVAL = "EINVAL"      # 值非法
    ENOENT = "ENOENT"      # 算法/模块不存在 (仿真用非法值之外的特例)
    ERANGE = "ERANGE"      # 超出 pid_max 等层级约束


@dataclass
class ValueEntry:
    """某个空间里某个参数的当前值 + 完整来源链。"""
    value: str
    source: str                       # "default" | "node-init" | "service:<id>" | ...
    tick: int
    history: list[dict] = field(default_factory=list)

    def snapshot(self) -> dict:
        return {"value": self.value, "source": self.source,
                "tick": self.tick, "history": list(self.history)}


class Namespace:
    """一个隔离空间 (netns/ipcns/utsns/pidns/usrns 或节点自身)。"""

    def __init__(self, kind: Scope, ident: str, node: "Node",
                 parent: "Namespace | None" = None, shared: bool = False):
        self.kind = kind
        self.id = ident
        self.node = node
        self.parent = parent
        self.shared = shared          # True = 节点空间的代理, 不持有自己的表
        self.table: dict[str, ValueEntry] = {}
        if not shared:
            self._initialize()

    def _initialize(self) -> None:
        for p in REGISTRY.values():
            if p.scope != self.kind:
                continue
            if p.init_policy == InitPolicy.RESET or self.parent is None:
                self.table[p.name] = ValueEntry(p.default, "default", self.node.tick)
            elif p.init_policy == InitPolicy.INHERIT:
                # 从创建者所在空间的当前值拷贝 (真实内核 ping_group_range 行为)
                src = self.parent.read(p.name)
                self.table[p.name] = ValueEntry(
                    src.value, f"inherited:{src.source}", self.node.tick)

    def read(self, name: str) -> ValueEntry:
        if self.shared:
            return self.node.init_space(self.kind).read(name)
        return self.table[name]

    def write(self, name: str, value: str, source: str,
              tick: int) -> ValueEntry:
        if self.shared:
            return self.node.init_space(self.kind).write(name, value, source, tick)
        old = self.table[name]
        old.history.append({"value": old.value, "source": old.source, "tick": tick})
        old.value, old.source, old.tick = value, source, tick
        return old


@dataclass
class ContainerSpec:
    service_id: str
    team: str
    host_network: bool = False
    host_ipc: bool = False
    privileged: bool = False
    # 启动参数 (走运行时 --sysctl, 受放行名单约束)
    boot_sysctls: dict[str, str] = field(default_factory=dict)
    # 运行起来之后进程自己写的 (绕过运行时名单, 只受内核权限约束)
    runtime_sysctls: dict[str, str] = field(default_factory=dict)


@dataclass
class BootFailure:
    service_id: str
    param: str
    reason: WriteError
    detail: str


@dataclass
class Container:
    spec: ContainerSpec
    node_name: str
    spaces: dict[Scope, Namespace]
    started: bool
    failures: list[BootFailure] = field(default_factory=list)
    applied: list[dict] = field(default_factory=list)
    denied: list[dict] = field(default_factory=list)


class Node:
    """一台节点 = 一套 init 命名空间 + 上面跑的容器。"""

    def __init__(self, name: str):
        self.name = name
        self.tick = 0
        self._ns_counter = 0
        self.init_ns: dict[Scope, Namespace] = {}
        for scope in Scope:
            # init 空间的表按 kind 分; node 级参数也住在这里
            ns = Namespace(scope, f"{name}:init:{scope.value}", self)
            self.init_ns[scope] = ns
        self.containers: list[Container] = []
        self.events: list[dict] = []

    def init_space(self, kind: Scope) -> Namespace:
        return self.init_ns[kind]

    # ------------------------------------------------------------ 节点侧
    def node_set(self, name: str, value: str, source: str = "node-config") -> None:
        """节点层 (运维/节点配置) 改参数, 等价于在 init 命名空间写。"""
        p = spec(name)
        if not p.validator(value):
            raise ValueError(f"节点配置 {name}={value} 非法 (EINVAL)")
        self.tick += 1
        ns = self.init_ns[p.scope]
        ns.write(name, value, source, self.tick)
        self.events.append({"tick": self.tick, "node": self.name,
                            "type": "node-set", "param": name,
                            "value": value, "source": source, "scope": p.scope.value})

    def node_read(self, name: str) -> ValueEntry:
        return self.init_ns[spec(name).scope].read(name)

    # ------------------------------------------------------------ 内部
    def _new_namespace(self, kind: Scope, parent: Namespace) -> Namespace:
        self._ns_counter += 1
        return Namespace(kind, f"{self.name}:{kind.value}:{self._ns_counter}",
                         self, parent=parent)

    def _kernel_permission(self, c: ContainerSpec, p: ParamSpec,
                           ns: Namespace) -> WriteError | None:
        """纯内核侧权限检查 (运行时名单不管这条路径)。

        真实能力模型 (仿真):
          只读参数           -> 任何容器 EACCES
          node 级全局参数    -> 必须特权 (CAP_SYS_ADMIN)
          共享 netns 写 net.* -> host 网络容器默认带 CAP_NET_ADMIN, 允许
          共享 ipcns 写 IPC  -> host IPC 容器默认带 CAP_IPC_OWNER, 允许
        """
        if p.readonly:
            return WriteError.EACCES
        if p.scope == Scope.NODE and not c.privileged:
            return WriteError.EACCES
        if ns.shared and p.scope in (Scope.NETNS, Scope.IPCNS):
            return None  # 对应能力随 host 网络/IPC 形态授予
        if ns.shared and not c.privileged:
            return WriteError.EACCES
        return None

    # ------------------------------------------------------------ 起容器
    def start_container(self, c: ContainerSpec,
                        runtime_allowlist: set[str]) -> Container:
        """按真实运行时顺序: 先建空间, 预检全部 --sysctl, 全过才写入。"""
        self.tick += 1
        spaces = self._create_spaces(c)
        cont = Container(c, self.name, spaces, started=False)

        # 阶段 1: 运行时放行名单 (docker/kubelet 在创建期就拦)
        preflight: list[tuple[ParamSpec, str, Namespace]] = []
        for name, value in c.boot_sysctls.items():
            p = spec(name)
            ns = self._resolve_space_for(spaces, p)
            if name not in runtime_allowlist:
                f = BootFailure(c.service_id, name, WriteError.EACCES,
                                f"运行时放行名单不含 {name}, 容器被拒绝创建")
                cont.failures.append(f)
                self._event("boot-denied", c, name, value, ns, WriteError.EACCES)
                continue
            if not p.validator(value):
                f = BootFailure(c.service_id, name, WriteError.EINVAL,
                                f"值 {value!r} 非法")
                cont.failures.append(f)
                self._event("boot-denied", c, name, value, ns, WriteError.EINVAL)
                continue
            preflight.append((p, value, ns))

        if cont.failures:
            # 真实行为: 任一 --sysctl 被拒, 整个容器起不来, 一条都不会写
            cont.started = False
            self.containers.append(cont)
            return cont

        # 阶段 2: 全部预检通过, 写入启动参数
        for p, value, ns in preflight:
            err = self._kernel_permission(c, p, ns)
            if err:
                f = BootFailure(c.service_id, p.name, err,
                                f"内核拒绝: {err.value}")
                cont.failures.append(f)
                self._event("boot-denied", c, p.name, value, ns, err)
                continue
            self.tick += 1
            ns.write(p.name, value, f"service:{c.service_id}", self.tick)
            cont.applied.append({"param": p.name, "value": value,
                                 "phase": "boot", "scope": p.scope.value,
                                 "shared": ns.shared})
            self._event("boot-set", c, p.name, value, ns)

        # 阶段 3: 容器进程运行期自己写 (不受运行时名单约束, 只受内核约束)
        for name, value in c.runtime_sysctls.items():
            p = spec(name)
            ns = self._resolve_space_for(spaces, p)
            if not p.validator(value):
                cont.denied.append({"param": name, "value": value,
                                    "error": WriteError.EINVAL.value})
                self._event("runtime-denied", c, name, value, ns, WriteError.EINVAL)
                continue
            err = self._kernel_permission(c, p, ns)
            if err:
                cont.denied.append({"param": name, "value": value,
                                    "error": err.value})
                self._event("runtime-denied", c, name, value, ns, err)
                continue
            self.tick += 1
            ns.write(name, value, f"service:{c.service_id}", self.tick)
            cont.applied.append({"param": name, "value": value,
                                 "phase": "runtime", "scope": p.scope.value,
                                 "shared": ns.shared})
            self._event("runtime-set", c, name, value, ns)

        cont.started = not cont.failures
        self.containers.append(cont)
        return cont

    def _create_spaces(self, c: ContainerSpec) -> dict[Scope, Namespace]:
        out: dict[Scope, Namespace] = {}
        for scope in (Scope.NETNS, Scope.IPCNS, Scope.UTSNS, Scope.PIDNS, Scope.USRNS):
            host = (scope == Scope.NETNS and c.host_network) or \
                   (scope == Scope.IPCNS and c.host_ipc)
            if host:
                out[scope] = Namespace(scope, f"{self.name}:shared:{scope.value}",
                                       self, shared=True)
            else:
                out[scope] = self._new_namespace(scope, self.init_ns[scope])
        out[Scope.NODE] = self.init_ns[Scope.NODE]
        return out

    def _resolve_space_for(self, spaces: dict[Scope, Namespace],
                           p: ParamSpec) -> Namespace:
        return spaces[p.scope]

    def _event(self, etype: str, c: ContainerSpec, name: str, value: str,
               ns: Namespace, err: WriteError | None = None) -> None:
        self.events.append({
            "tick": self.tick, "node": self.name, "type": etype,
            "service": c.service_id, "team": c.team, "param": name,
            "value": value, "scope": spec(name).scope.value,
            "namespace": ns.id, "shared": ns.shared,
            "error": err.value if err else None,
        })

    # ------------------------------------------------------------ 读视图
    def container_view(self, cont: Container) -> dict[str, dict]:
        """容器视角能看到的全部参数值和来源。"""
        view: dict[str, dict] = {}
        for name, p in REGISTRY.items():
            ns = self._resolve_space_for(cont.spaces, p)
            e = ns.read(name)
            view[name] = {"value": e.value, "source": e.source,
                          "tick": e.tick, "namespace": ns.id,
                          "shared": ns.shared, "scope": p.scope.value}
        return view
