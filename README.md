# sysctl_lab —— 容器内核参数隔离分析与仿真工具

纯 Python 标准库实现，零第三方依赖。节点内核、命名空间、容器运行时、平台放行名单
全部由仿真代替，按真实 Linux 内核规则建模。

## 背景问题

- 容器改 `net.*` 有时只影响自己，有时（host 网络）等于改整台节点；
- `fs.file-max`、`vm.*` 这类参数整机只有一份，容器里改就是改节点；
- 新命名空间的值不都是"默认值"——大部分 RESET 回编译期默认，
  少数（`net.ipv4.ping_group_range`）从创建者空间**继承当前值快照**；
- 平台放行名单与真实归属脱节：错放全局参数、漏放安全参数。

## 内核语义模型 (`params.py` + `engine.py`)

51 个参数，每个带四个真实属性：

| 属性 | 取值 | 含义 |
|---|---|---|
| `scope` | netns / ipcns / utsns / pidns / usrns / **node** | 参数归哪个空间所有 |
| `init_policy` | reset / **inherit** / shared | 新空间创建时初值从哪来 |
| `readonly` | true/false | 容器内是否根本写不了 |
| `effect` | new_sockets_only / immediate / … | 改动作用于新连接还是立即全局生效 |

仿真的关键行为：

1. 每个命名空间持有自己的 sysctl 表；node 级参数只有 init 空间一份（shared）。
2. 新空间：`reset` → 编译期默认；`inherit` → 拷贝创建者当前值；`shared` → 无副本。
3. host 网络/IPC 容器的写操作直接落到节点 init 空间（带 CAP_NET_ADMIN/IPC_OWNER，
   内核允许——误伤事故正是这样发生的）。
4. 非特权容器写 node 级参数 → EACCES；特权容器能写，但全节点陪葬。
5. 运行时名单只在**容器创建期**检查 `--sysctl`；进程起来之后自己 `sysctl()`
   绕过名单，只受内核权限约束（两条路径分别建模）。
6. 任一启动参数被拒 → 整个容器创建失败，合法参数也不会写入（真实运行时行为）。
7. 非法值 EINVAL、拥塞控制算法模块未加载 ENOENT、只读 EACCES 均有仿真。
8. 每个值带 provenance（default / node-baseline / inherited:xxx / service:xxx）
   和完整变更历史，可回答"这个值最后是谁写的、谁能看到"。

## 四项能力对应

1. **逐参数推演**：`scenario.py` 在 6 节点 33 服务上跑三种策略，
   输出每个容器、节点上每个参数的最终值、来源和"谁改了谁的"误伤事件。
2. **按真实归属重分三类** (`classification.py`)：
   safe（私有副本，放心改）/ dangerous（整机一份或共享空间写入）/
   denied（只读或非特权 EACCES）。同一参数在 host 网络容器里会从 safe 翻成 dangerous。
3. **时序差异** (`scenario.ordering_demo`)：节点先改 vs 先起容器，
   只有 inherit 类参数两种顺序结果不同，reset/shared 各有确定结论。
4. **集群整改方案** (`planner.py` + `remediation.py`)：
   名单增删、全局参数节点层统一设置、冲突值按值拆专用节点、
   host 网络需求收回到节点层、非法/只读需求标记为需人工改配置；
   并按方案重建集群复盘验证。

## 用法

```bash
# 文字报告（指标、误伤事件、时序演示、整改方案）
python3 -m sysctl_lab.cli run

# 只看时序演示
python3 -m sysctl_lab.cli order

# 导出全量 JSON 快照
python3 -m sysctl_lab.cli json > snapshot.json

# Web 控制台（页面 + /api/data）
python3 -m sysctl_lab.cli web --port 8000

# 测试
python3 -m unittest sysctl_lab.tests
```

## 仿真数据集关键结果

| 策略 | 起不来服务 | 被误伤服务 | 未满足需求 |
|---|---|---|---|
| 旧放行名单（14 条，含 4 条错放） | 23 | 4 | 34 |
| 一刀切全禁 | 31 | 0 | 59 |
| 真值安全名单（41 条） | 9 | 4 | 10 |
| 按方案整改后 | 3（仅非法/只读配置） | **0** | 3 |

- 平台朴素归类正确率仅 **23.5%**（51 个参数判对 12 个）。
- 整改后剩下的 3 个失败是需求本身不成立（只读参数、非法端口范围、未加载的
  拥塞控制模块），平台无法代满足，必须改服务配置——工具如实计入而不是偷偷吞掉。
