"""参数分类: 平台朴素判断 vs 按真实内核归属重判。

三类 (题目要求):
  SAFE      能放心让容器改 —— 容器持有私有副本, 且写入不落到共享空间
  DANGEROUS 改了会影响别人 —— 整机一份, 或容器以 host 网络/IPC 共享节点空间
  DENIED    改不了 —— 内核只读, 或非特权容器对全局参数没有 CAP_SYS_ADMIN

关键: 同一个参数的类别随容器形态变化 —— net.* 在私有 netns 里是 SAFE,
在 hostNetwork 容器里就是 DANGEROUS。
"""
from __future__ import annotations

from dataclasses import dataclass

from .engine import ContainerSpec
from .params import REGISTRY, Scope, ParamSpec

SAFE = "safe"            # 可放心放行
DANGEROUS = "dangerous"  # 会影响别人
DENIED = "denied"        # 容器里改不了


@dataclass
class Verdict:
    name: str
    cls: str
    why: str
    scope: str
    readonly: bool


def classify_truth(p: ParamSpec, container: ContainerSpec | None = None) -> Verdict:
    """按真实内核归属分类。container=None 表示对"默认私有命名空间容器"的结论。"""
    c = container or ContainerSpec(service_id="-", team="-")

    if p.readonly:
        return Verdict(p.name, DENIED, "内核只读参数, 任何容器写入都返回 EACCES",
                       p.scope.value, True)

    if p.scope == Scope.NODE:
        # 归属即危险: 整机一份, 任何成功写入都会波及同节点所有容器。
        # 非特权容器写了会 EACCES (由引擎在写时判定), 但不改变它的危险归属。
        return Verdict(p.name, DANGEROUS,
                       "整机共用一份, 写成功就改整台节点; 非特权容器实际写入会被 "
                       "EACCES 拒绝, 特权容器写入则构成跨团队事故源",
                       p.scope.value, False)

    # 命名空间级参数: 看容器是否把该空间共享给了主机
    shared = ((p.scope == Scope.NETNS and c.host_network) or
              (p.scope == Scope.IPCNS and c.host_ipc))
    if shared:
        kind = "host 网络" if p.scope == Scope.NETNS else "host IPC"
        return Verdict(p.name, DANGEROUS,
                       f"参数本身是 {p.scope.value} 级, 但该容器用{kind}共享节点空间, "
                       "写入会直接改到节点和同形态容器",
                       p.scope.value, False)

    return Verdict(p.name, SAFE,
                   f"{p.scope.value} 私有副本, 只影响本容器 (新空间按 "
                   f"{p.init_policy.value} 取初值)",
                   p.scope.value, False)


def classify_naive(allowlist: set[str], p: ParamSpec) -> Verdict:
    """平台现状的朴素逻辑: 名单里 = 安全放行, 名单外 = 一律禁止。

    这正是事故根源 —— 名单与真实归属脱节, 既会放进危险参数,
    也会拦住只影响自己的参数。
    """
    if p.name in allowlist:
        return Verdict(p.name, SAFE, "平台放行名单内, 被当作安全参数",
                       p.scope.value, p.readonly)
    return Verdict(p.name, DENIED, "不在放行名单, 平台一刀切拒绝",
                   p.scope.value, p.readonly)


def truth_table(containers: list[ContainerSpec] | None = None) -> list[Verdict]:
    """全参数真值表 (默认形态容器)。"""
    return [classify_truth(p) for p in REGISTRY.values()]


def truth_table_for(c: ContainerSpec) -> list[Verdict]:
    return [classify_truth(p, c) for p in REGISTRY.values()]


def safe_allowlist(containers: list[ContainerSpec] | None = None) -> set[str]:
    """推荐放行名单: 对默认私有命名空间容器为 SAFE 的全部参数。

    hostNetwork / hostIPC 容器在调度层单独约束 (见 planner),
    它们即使写 net.* 也必须走节点层审批。
    """
    return {p.name for p in REGISTRY.values()
            if classify_truth(p).cls == SAFE}


def confusion(allowlist: set[str]) -> dict:
    """朴素名单 vs 真实归属的混淆统计 (按默认私有容器口径)。"""
    matrix = {"naive_safe_truth_safe": 0, "naive_safe_truth_dangerous": 0,
              "naive_safe_truth_denied": 0, "naive_denied_truth_safe": 0,
              "naive_denied_truth_dangerous": 0,
              "naive_denied_truth_denied": 0}
    rows = []
    for p in REGISTRY.values():
        naive = SAFE if p.name in allowlist else DENIED
        truth = classify_truth(p).cls
        if naive == SAFE:
            key = {SAFE: "naive_safe_truth_safe",
                   DANGEROUS: "naive_safe_truth_dangerous",
                   DENIED: "naive_safe_truth_denied"}[truth]
        else:
            key = {SAFE: "naive_denied_truth_safe",
                   DANGEROUS: "naive_denied_truth_dangerous",
                   DENIED: "naive_denied_truth_denied"}[truth]
        matrix[key] += 1
        rows.append({"param": p.name, "naive": naive, "truth": truth,
                     "scope": p.scope.value, "in_allowlist": p.name in allowlist})
    total = len(REGISTRY)
    correct = matrix["naive_safe_truth_safe"] + matrix["naive_denied_truth_denied"]
    # 朴素法没有 dangerous 概念, 真值为 dangerous 的全部算错
    matrix["accuracy"] = correct / total
    return {"matrix": matrix, "rows": rows, "total": total,
            "correct": correct}
