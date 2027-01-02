# Authxly v1 公开接口与升级边界

八个模块统一发布为 `v1.0.0`，保留自 v0.10.2 冻结的公开接口。升级时将项目使用的 Authxly 模块统一到同一版本。

## 正式版兼容性

`v1.0.0` 沿用 rc.2 的公开接口与存储格式。发布前预演结果见[正式版验收记录](RELEASE_CANDIDATE.md#v100-发布前验收)。

从 rc.1 升级时需同时核对[rc.2 的兼容边界](#rc2-的兼容边界)。从 rc.2 升级无需修改宿主源码或重建表。切换前停写并交接检查点，回退时继续使用已包含最新撤权、队列和幂等回执的分区。

## v1.2.1 候选版

补丁版沿用 v1.2.0 的公开接口、配置和持久化格式。换发排队与内存发布锁只在本进程内生效。升级或回退前停写，等待队列中的请求、发布者和 Worker 退出，先核对未确认的提交。按原顺序恢复分区和加密包装，核对检查点、撤销、租约、回执和资源配置后再开放写入。内存存储不提供跨进程持久化。

使用下方四份源码在同一 SQLite 数据库上演练 v1.2.0 → v1.2.1 → v1.2.0 → v1.2.1。省略 `--patch-source` 时只覆盖原有的索引和资源兼容性演练。

## 历史源码快照

三个 `baseline/*` 分支分别从迁移演练归档创建，每个分支只有一个独立根提交。已从远端重新检出并按原归档的 `SHA256SUMS` 校验，849 个文件全部一致。以下四份源码已通过 `--index-migration` 的 SQLite 升级、回退和再次升级演练。它们保留候选版 Go 源码、模块与工作区清单、版本说明和许可。快照没有正式版本标签，也不包含完整的开发历史或主线工具。请从主线运行演练和压测脚本，把这些目录作为输入。复测时固定到表中的提交，不要以 `main` 上的合并改造结果代替中间版本。

| 候选版 | 远端分支或主线提交 | 固定提交 | 文件数 | 参数与用途 |
|---|---|---|---:|---|
| v1.0.1 | [baseline/v1.0.1](https://github.com/apus-run/authxly/tree/baseline/v1.0.1) | `36294b051597c9e20e7a650ad3adb2f1c9d060a1` | 279 | `--previous-source`，保留链表读写 |
| v1.0.2 | [baseline/v1.0.2](https://github.com/apus-run/authxly/tree/baseline/v1.0.2) | `58360066711277cf66f63c396ba4380b32e164a0` | 284 | `--bridge-source`，链表写入、双格式读取与清理，含 64 位游标和 SQL 范围修复。也是 R6、A26 的历史对照 |
| v1.1.0 | [baseline/v1.1.0](https://github.com/apus-run/authxly/tree/baseline/v1.1.0) | `6e2483b129fbd60d8f4e6f7feab403c2b3989757` | 286 | `--index-source`，队列索引写入，含游标、Redis 点查与 Worker 错误处理修复 |
| v1.2.0 | [main 历史提交](https://github.com/apus-run/authxly/commit/e23074630411935895c410f254c030a3278a5250) | `e23074630411935895c410f254c030a3278a5250` | — | `--patch-source`，资源授权、补丁回退与 v1.2.1 性能对照 |

从官方仓库完整克隆的主线根目录执行以下命令。已克隆单个分支时，显式抓取下列分支。浅克隆要先补齐主线历史。脚本依赖 Git 跟踪的文件、历史标签、v1.0.0 模块及已缓存的外部 Go 依赖。请保留各工作树的 Git 元数据。

```sh
git fetch --tags origin 'refs/heads/baseline/*:refs/remotes/origin/baseline/*'
src=$(mktemp -d)
git worktree add --detach "$src/v1.0.1" 36294b051597c9e20e7a650ad3adb2f1c9d060a1
git worktree add --detach "$src/v1.0.2" 58360066711277cf66f63c396ba4380b32e164a0
git worktree add --detach "$src/v1.1.0" 6e2483b129fbd60d8f4e6f7feab403c2b3989757
git worktree add --detach "$src/v1.2.0" e23074630411935895c410f254c030a3278a5250
```

在同一终端运行 [SQLite 独立宿主演练](../scripts/check_consumer.py)。将 `--index-migration` 换成 `--preview` 可同时检查独立安装和历史升级。

```sh
python3 -B scripts/check_consumer.py --index-migration \
  --previous-source "$src/v1.0.1" --bridge-source "$src/v1.0.2" \
  --index-source "$src/v1.1.0" --patch-source "$src/v1.2.0"
```

演练和压测结束后，在同一终端执行以下命令移除本次创建的工作树。若目录内有改动，先检查和保存改动。

```sh
for v in v1.0.1 v1.0.2 v1.1.0 v1.2.0
do
  git worktree remove "${src:?}/$v"
done
rmdir "$src"
```

## v1.2.0 候选版

`authxly.Config` 和 `fosite.ServiceConfig` 末尾新增 `Resources []string`，`model.Prompt` 末尾新增 `Audience string`，根包别名与 `FormPrompt` 同步可见。使用位置式初始化的宿主改用具名字段。若将 Prompt 序列化给其他服务，须确认它们能接收新增字段。既有方法、存储表和授权记录格式保持不变。

1. 先按下节完成 v1.1.0 交接。保持 `Resources` 为空，先升级所有实例、设备确认页、交互服务、管理工具和 Worker。验证默认流程、检查点和幂等回执。Fosite 依赖同版根模块，发布时须统一模块版本。
2. 核对[资源配置](SPEC.md#v120-fosite-资源选择)、客户端白名单、授权页展示、策略与内省凭据后再启用额外目标。旧程序可能忽略签名请求中的资源，禁止将新请求发给旧实例。
3. 回退前停止新建非默认授权，盘点 PAR、在途登录和同意、设备码、授权码、刷新族及未过期访问令牌。先在新版本撤销须立即失效的授权并向相应资源服务核对内省结果。停止写入和 Worker，交接当前分区、租约、检查点和回执。
4. 回到 v1.1.0 后验证默认流程。非默认交互和设备确认无法继续，换码及刷新被拒绝，通知客户端重新授权。未撤销的访问令牌仍可能可用。保留最新撤销状态，禁止用旧备份覆盖当前分区。首次写入队列索引后的最低版本限制继续生效。

[SQLite 跨版本演练](../scripts/testdata/migration/resource_test.go)在同一数据库上使用分离的宿主进程。它先签发默认令牌，再启用非默认资源，随后回退、重新升级并核对授权及撤销。演练只在短期凭据仍有效时复用它们。按[历史源码快照](#历史源码快照)准备三个中间版本，已缓存对应正式版时可省略相应参数。脚本核对各目录 CHANGELOG 的首个版本，缺失版本或传错目录会中止演练。

正式发布前，Fosite 清单仍固定到旧版根模块。直接开发使用仓库的 go.work。默认 `./verify.sh` 在临时模块代理中验证依赖新版根模块的适配器，不改项目清单。

## v1.1.0 候选版

新增 `WorkerConfig.Concurrency int`，根包别名同步生效。原有具名字段初始化保持串行默认值。使用位置参数的宿主须改为具名字段，例如 `ax.WorkerConfig{BatchSize: 100, Deliver: deliver}`。显式增加并发前，检查共享状态、下游容量、超时和幂等性。详见[调度契约](SPEC.md#10-事件与恢复)。

**兼容前提**　先按下节核对命名，并将所有服务、管理程序、清理器及 Worker 升级到 v1.0.2。完成停写和检查点交接演练后，统一升级根模块和适配器到 v1.1.0。旧 Redis 写入方不能维护 `claimRev`，旧清理器不能删除客户端索引任务。不得跳过 v1.0.2，也不得让旧进程与新进程混写。

**回退**　首次创建新索引时在部署记录中逐分区标记最低可读写版本 v1.0.2。回退前停写、等待回调退出、核对最新租约和幂等回执。保留原分区和加密包装顺序，由 v1.0.2 恢复服务。该版本可读取并清理队列与链表，新增授权继续写链表。再次升级时两段均可读取。禁止通过恢复旧备份或删除历史序号继续降级。

## v1.0.2 切换与回退

v1.0.2 为兼容版本，尚未发布。它沿用 SQL 表结构和链表写入，可以读取并清理两种客户端索引。升级前先停写并停止所有旧 Worker，记录 API 服务、批处理、管理工具与 Worker 的版本、表名、分区、包装顺序、检查点、租约、撤销状态和幂等回执。

**首次切换前检查**　汇总所有宿主配置中的队列名为 JSON 字符串数组。逐个检查权威存储，覆盖全部分区、现存任务与空队列保留的序号。以下命令按后端选用。检查器只读，发现重名或读取失败时以非零状态退出。

```sh
python3 scripts/check_index_queues.py --config config.json --sqlite offline.db --table authxly_kv
python3 scripts/check_index_queues.py --config config.json --queues queues.json
python3 scripts/check_index_queues.py --config config.json --redis-keys redis-keys.json
```

- SQLite 使用离线文件。PostgreSQL 和 MySQL 将下列查询的队列名按原始字节解码为 UTF-8，导出为 JSON 字符串数组 `queues.json`。自定义表名需同时替换两张表的前缀。
- Redis 在停写状态对全部主节点逐个完成 SCAN，覆盖配置前缀下的所有分区，导出物理键名的 JSON 字符串数组。检查器识别队列哈希及其顺序、就绪集合。自定义后端通过 `--queues` 提供等效清单。检查器无法判断清单是否完整。
- 队列名精确匹配 `index/client/v1/` 加 64 位小写十六进制时，停止首次切换。宿主迁移业务队列和历史序号，核对顺序、延时、租约、回执后重新检查。禁止直接删除重名数据或将其解释为授权任务。

```sql
SELECT q FROM authxly_kv_jobs UNION SELECT q FROM authxly_kv_order
```

**切换**　统一升级宿主使用的全部模块，按原分区与包装顺序打开存储，先只读检查再放行写入。禁止混用不同版本的写入或清理进程。未写入过新索引时可停写交接回 v1.0.1。旧程序不能解析新版游标，回退时重启分页任务并按授权 ID 去重。

**首次写入新索引后**　按分区持久记录最低可用版本 v1.0.2，即使队列已清空也不得继续降级。保留最新分区，核对检查点、撤销状态、过期租约和业务结果。此时保留队列属于系统数据，不能再按首次切换流程迁走。

**本地演练**　按[历史源码快照](#历史源码快照)准备目录并运行独立宿主检查。演练使用临时文件代理和 SQLite 数据库。v1.0.1、v1.0.2、v1.1.0 缺少任一版本都会中止演练。

[演练用例](../scripts/testdata/migration/index_test.go)检查只读试运行、恢复写入、回退、再次升级和重启清理。v1.1.0 实际写入新索引，v1.0.2 接手后新增旧链表授权并清理两种格式。覆盖默认分区、嵌套分区和不同加密包装顺序。演练先由 v1.0.1 推进检查点并领取任务，再退回 v1.0.0 核对。首次写入新索引后，跨 v1.1.0 和 v1.0.2 传递分页游标及有效租约，核对旧检查点和失效租约被拒绝、撤销和回执仍有效。全量 `--preview` 还会验证早期版本到 v1.0.2 的迁移和回退。早期模块缓存缺失时，预演从本地对应模块的历史 Git 标签生成临时文件代理，保留当时的 go.mod。该过程不会向全局模块缓存写入模拟版本，正式版检查仍使用实际发布的模块。

## 范围

以下路径均相对于 `github.com/apus-run/authxly`，共八个模块、十五个公开包。精确声明见 [PUBLIC-API.txt](../PUBLIC-API.txt)，行为约定见[协议与宿主契约](SPEC.md)。

| 模块 | 公开包 | 主要承诺 |
|---|---|---|
| 根模块 | 根包、`model`、`store` | 实例装配、交互、管理、事件、领域类型与事务接口。根包的公开别名沿用原类型身份 |
| 根模块 | `resource`、`storage/kv`、`storage/memory` | 资源验证、后端扩展、命名空间与内存存储 |
| 根模块 | `providertest`、`storetest` | 提供方及存储实现的公开测试工具 |
| `storage/db`、`storage/rdb` | 各模块根包 | 持久化构造、配置、迁移与存储方法 |
| `contrib/authnly`、`contrib/authzly` | 各模块根包 | 宿主会话和授权适配 |
| `contrib/fosite`、`contrib/zitadel`、`contrib/oidcclient` | 各模块根包 | 提供方、设备授权、上游 OIDC 适配 |

冻结包含包路径、包名、模块归属、最低 Go 版本、导出类型、字段及标签、常量值、函数、变量类型和方法集。调用方和实现方都受保护。向宿主实现的接口增加方法同样会使旧程序失去兼容性。内部包、示例程序、仓库内验证宿主和脚本本身不作为 SDK 入口。

- 宿主通过 `New(Config)` 装配 `Authority`。独立管理程序可从 `NewAdmin` 开始。令牌签发、协议状态转换和事务协调继续由内部账本处理。
- [宿主和存储契约](../ports_test.go)对 12 组接口双向检查，显式列出队列与辅助状态方法。同时验证七组根包与模型错误在包装后仍可通过 `errors.Is` 双向识别。提交结果未知时仍需对账。
- 保留两个引擎各自的[能力差异](RELEASE_CANDIDATE.md#2-提供方能力矩阵)。公开签名相同也必须复核发现地址、部分授权、令牌失效、退出、队列交接及错误语义。
- 从 v0.10.x 升级到 v1.0.0 可沿用宿主源码和原分区。继续升级到 v1.1.0 时按上文处理 `WorkerConfig` 字面量和 v1.0.2 交接。切换时停写、交接检查点并确认在途任务。回退时保留最新撤销、回执和业务结果。更早版本按[迁移指南](../tasks/spec-authxly-api-migration.md)处理。

## rc.2 的兼容边界

rc.2 继续使用 rc.1 冻结的接口和存储布局。错误处理更严格，升级前核对退出地址、签名请求的外层参数、成功回调和会话索引。具体变化见[候选版验收](RELEASE_CANDIDATE.md#v100-rc2-候选版验收)。

八个模块保留[既有最低版本](RELEASE_CANDIDATE.md#3-模块与依赖)。根模块为 Go 1.25.0，ZITADEL 为 1.26.0，SQL 和 Redis 为 1.27，其余四个适配器为 1.27.5。按 [Go 工具链规则](https://go.dev/doc/toolchain)复核时，`authnly v0.2.1`、`authzly v1.0.0` 要求 1.27.5，Fosite 适配器也直接依赖二者。对 `contrib/oidcclient` 运行 `GOWORK=off go mod tidy -go=1.27 -diff` 仅显示 go 指令变化。它的 1.27.5 下限沿用冻结决定，未据此宣称更低版本已经得到验证。

## 验证

从仓库根目录运行。冻结检查需要本地 Git 历史中的 v0.10.2 发布提交、工作区工具链及获取 Go 工具和依赖的能力。完整迁移还需要历史标签、SQLite 的 CGO 环境和已缓存的历史模块。

```sh
python3 scripts/check_api.py
./verify.sh --workspace
python3 scripts/dependencies.py
python3 scripts/check_consumer.py --preview
```

[冻结检查](../scripts/check_api.py)从固定提交提取基线。它先核对包清单、当前快照和工作区重新生成的签名，再用固定版本的 `golang.org/x/exp/cmd/apidiff` 逐包比较编译器导出信息。工具安装在临时目录。v1.1.0 允许新增 `WorkerConfig.Concurrency`。v1.2.0 另允许以上三个尾部字段及 `FormPrompt.Audience` 的字段提升。其余声明变化、语义差异或工具失败都会阻止检查通过。仅更新快照无法消除与基线的差异。修改私有字段也可能破坏可比较性，进而使宿主无法继续把该类型用作 map 键。

[独立宿主验证](../scripts/check_consumer.py)关闭工作区，检查实际选版、模块校验和及执行结果。`--preview` 在临时文件代理中使用待发布版本，覆盖独立安装和全量迁移。rc.2、rc.1 和 v0.10.x 宿主先只升级依赖，用旧宿主源码编译并运行授权、机器授权示例及退出测试，然后在另一个临时目录完成正式切换和回退。旧版本缺少的交接探针由本仓库提供。

在 `v1.0.0` 标签的检出目录执行以下命令，从 GitHub 验证正式版的独立安装、迁移与回退。 结果见[正式版远端验收](RELEASE_CANDIDATE.md#v100-远端验收)。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --released
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

冻结检查以当前平台、默认构建标签和工作区的依赖选择为准。它不能证明所有平台、第三方实现或生产数据都能无损切换。自定义存储还需运行 `storetest.Run` 并在目标拓扑演练恢复。若确需变更冻结接口，先记录受影响宿主、源代码替换、数据交接和回退办法，再更新候选基线并重新验收。
