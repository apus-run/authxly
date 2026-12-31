# Authxly 发布与验收记录

v1.0.0 已发布，八个模块使用相同版本号。安装与验证命令见[接口冻结约定](API_FREEZE.md#验证)。升级前请阅读[切换与回退方案](../tasks/spec-authxly-api-migration.md#v0100-升级与回退)。历史稳定版复验见 [v0.10.2 验收报告](https://github.com/apus-run/authxly/blob/1ec639c5ef072bfd5d24000392c2f3046259ec78/docs/RELEASE_CANDIDATE.md)。

## v1.0.0 远端验收

2026-12-31，macOS arm64。根模块及七个子模块的注释标签都指向 [221020b](https://github.com/apus-run/authxly/commit/221020b9f36d2ce3e4d0e2169c6e7f65b517390d)。[发布提交的 GitHub Actions](https://github.com/apus-run/authxly/actions/runs/52944126079) 已通过。

分别使用空模块缓存从 GitHub 直连与公共 Go 代理下载。两个来源的八份模块清单、归档中每个文件和 16 个校验和均与发布预演一致。直连下载核对了 Git 仓库、标签和提交。公共代理上的八个 `@latest` 均解析到 `v1.0.0`。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --released
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

| 验收项 | 结果 |
|---|---|
| 独立安装 | Go 1.27.5 下，八个独立项目及双引擎宿主关闭工作区、不使用本地替换，通过实际选版、只读竞态测试与模块校验 |
| 根模块 | Go 1.25.8 的空项目仅依赖正式版根模块，通过 16 项存储契约、宿主接口和跨包错误契约 |
| 旧宿主源码 | rc.2、rc.1 和三个 v0.10.x 版本的宿主仅升级依赖，原样运行授权、内省、退出故障及机器授权示例。五套基线的 80 组模块搭配全部可编译 |
| 迁移回退 | 15 条路径均通过。240 组跨版本搭配中 160 组可编译，较早版本的 80 组已知接口差异按预期拒绝 |

SQLite 上，七套基线完成同库切换及回退，八套更早的基线完成隔离交接与重复导入。16 次含延期任务或死信的降级均在导入前被拦截。15 次恢复各验证一条退出完成事件及一次业务效果。旧版本和第三方依赖可复用已下载的模块缓存。

使用从远端安装的 rc.2 和 v1.0.0 构建交接探针。在 SQLite、MySQL、Redis 单机和三主节点集群上，由 rc.2 写入和领取任务、v1.0.0 接管并写入新任务、rc.2 再次接管。四种后端均保留状态、租约、队列顺序和到期边界。交接使用临时实例与合成数据。

## v1.0.0 发布前验收

以 [rc.2 发布提交](https://github.com/apus-run/authxly/commit/4394251676d784e6573fa58ae3c881d033e49346) 为直接基线，继续执行[接口冻结约定](API_FREEZE.md)。下列命令在包含历史标签及所需依赖缓存的开发副本中运行，`--preview` 使用隔离文件代理。正式版远端验收应在八个标签发布后从对应提交执行 `--released` 和 `--migration`。

```sh
python3 scripts/check_api.py
python3 scripts/dependencies.py
AUTHXLY_PG=1 ./verify.sh --workspace
python3 scripts/check_consumer.py --preview
```

2026-12-31，macOS arm64。开发分支仍引用 rc.2。另在隔离副本中按发布顺序将八个模块统一为 `v1.0.0`，通过本地文件代理运行 `python3 scripts/check_consumer.py --released`。历史版本和第三方依赖使用已下载的模块缓存。

| 验收项 | 本地结果 |
|---|---|
| 接口冻结 | 分别与 v0.10.2 和 rc.2 比对，八个模块的路径、最低 Go 版本、十五个公开包的签名与逐包 apidiff 均无差异。预演包内 227 份 Go 文件与已发布的 rc.2 逐字节一致 |
| 独立安装 | Go 1.27.5 下，八个独立项目及双引擎宿主关闭工作区、不使用本地替换，通过实际选版、只读竞态测试和模块校验。Go 1.25.8 下，根模块单独验证通过，两个仅依赖根模块的宿主分别用 rc.2 和正式版预演包通过存储、接口和错误契约 |
| 依赖 | 10 个项目通过 `go mod tidy -diff` 和 `go mod verify`。八份模块包及其 go.mod 的 16 个校验和与预演清单一致。在线核对 129 个外部依赖版本，未选中撤回版本 |
| 源码兼容 | rc.2、rc.1、v0.10.2、v0.10.1 和 v0.10.0 的宿主仅升级依赖后均原样运行通过。这五套基线的 80 组模块搭配全部编译成功 |
| 历史版本 | 维护版至 rc.2 的 15 条升级及回退路径全部通过。共计 240 组跨版本搭配，160 组可编译，其余 80 组均因 v0.9.0 及更早版本的已知接口差异按预期拒绝 |

**存储交接**　SQLite 上，v0.8.0 起的七套基线完成同库切换与回退，更早的八套基线完成隔离交接及重复导入。16 次含延期任务或死信的降级均在导入前被阻止。15 次恢复各产生一条退出完成事件和一次业务效果。

另在 SQLite、MySQL、Redis 单机及三主节点集群上，用 rc.2 写入并领取任务，正式版预演包接手并写入新任务，再由 rc.2 接管。四种后端均保留状态、租约、队列顺序和到期边界。SQLite、MySQL、miniredis、Redis 单机与集群各通过三轮存储契约测试。MySQL 不变租约在默认配置和 `clientFoundRows=true` 下各通过三轮。

**运行与恢复**　全工作区的 vet 和竞态测试、Fosite standalone、PostgreSQL 同步主备、跨连接池撤权与双引擎对照均通过。故障恢复覆盖 SQLite 重启、提交响应丢失、PostgreSQL 备库提升和 Redis AOF 强制重启。仅用临时实例与合成数据。

```sh
AUTHXLY_PG=1 AUTHXLY_REDIS_RESTART=1 ./scripts/recovery.sh
RACE=1 SOAK_SECONDS=10 SOAK_STORES=memory,sqlite,postgres ./scripts/soak.sh
```

本轮短测中，内存、SQLite、PostgreSQL 各完成 10 轮、40 条流程，状态冲突均为零。鉴于 Go 源码完全一致，六后端与 JWKS 的小时级结论沿用 [rc.2 的 3,600 秒实测](STABILITY.md#v100-rc2-小时级实测)。

**发布判断**　未发现阻断项。公开接口和存储布局保持冻结。正式发布时仍须按最终文件内容重算模块校验和，发布八个标签后再从远端复验独立安装与迁移回退。

## v1.0.0-rc.2 候选版验收

根模块及七个子模块统一发布为 `v1.0.0-rc.2`。Go 公开接口、最低版本、SQL 表和索引、Redis 键与版本格式、队列载荷均保持不变。无需重建存储。切换时仍须停写并交接最新检查点。

| 升级核对 | rc.2 的行为 |
|---|---|
| 后通道退出 | 登记最终 HTTPS 地址。默认及自定义客户端遇到 3xx 都停止，按投递失败处理。仅 200、204 确认成功 |
| OIDC 与宿主会话 | 配置成功回调。未配置时向错误回调报告 `ErrInvalidConfig` 或返回 500，state 和授权码仍可使用。Authnly 缺少 Manager 或所需的会话索引时返回 `ErrInvalid` |
| 签名请求与时间 | PAR 的授权参数放在 JAR 内，外层多余参数返回 400。`max_age` 的两种表示遵守相同上限。DPoP 在整数转换前检查 RSA 指数。资源内省保留亚秒容差 |
| 存储 | SQL 队列出现无效负计数返回冲突。MySQL 只有核实原行及租约内容后才接受零变化。内存按键稳定处理相同到期时间。Redis 复用本次事务已读取的值和缺失结果 |
| 性能 | [重复读基准与协议对照](STORAGE_BENCHMARKS.md)记录适用场景和分配成本。SQL 会话反射实验未显示稳定耗时收益，保留原有上下文判断 |

### rc.2 远端复验

在 `v1.0.0-rc.2` 标签下执行。显式指定候选版本，检查独立宿主和从 rc.1 到维护版的各条迁移与回退路径。

```sh
python3 scripts/check_api.py
GOPROXY=direct python3 scripts/check_consumer.py --candidate
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

**远端结果**　2026-12-31，macOS arm64。八个候选版注释标签都指向 [4394251](https://github.com/apus-run/authxly/commit/4394251676d784e6573fa58ae3c881d033e49346)。[发布提交的 GitHub Actions](https://github.com/apus-run/authxly/actions/runs/52939000518) 已通过。清理预演缓存后，使用 `GOPROXY=direct` 直连 GitHub 并核对每个标签、提交和来源。另用空模块缓存从 `https://proxy.golang.org` 下载。两个来源的八份模块清单、包内各文件和 16 个校验和均与预演一致。复验时，该代理上八个模块的 `@latest` 均解析到稳定版 v0.10.2。安装候选版须显式指定 `@v1.0.0-rc.2`。

| 验收项 | 结果 |
|---|---|
| 冻结检查 | 与 v0.10.2、rc.1 的模块、包名、最低工具链、公开签名及逐包 apidiff 比对均无差异 |
| 独立安装 | Go 1.27.5 的八个独立模块项目和双引擎宿主通过只读竞态测试、实际选版及 `go mod verify`。关闭工作区，未使用本地替换。12 项远程签名子测试通过 |
| 根模块 | Go 1.25.8 的空项目只引入候选版根模块。16 项存储契约、12 组双向接口契约及 7 组跨包错误判定通过 |
| 下载包 | 根模块、KV、内存、Fosite standalone 通过。SQLite、MySQL、miniredis、Redis 单机与集群的存储契约各通过三轮。另以竞态检测三轮复验后通道重定向拦截、OIDC 回调、会话配置、亚秒偏移、JAR、RSA 公钥边界、队列计数、Redis 重复读取与冲突、内存清理顺序和 JWKS 刷新 |
| 实际依赖 | 10 个项目在工作区外通过清单、校验和、vet 与竞态测试。在线核对 129 个外部模块版本，无撤回项入选。独立 Fosite 宿主自动选中 Ristretto `v1.0.2-0.20241022202106-25f8c5655365` |
| 旧宿主运行 | rc.1、v0.10.2、v0.10.1 和 v0.10.0 的宿主仅更新依赖后，使用原源码运行授权、内省、退出故障及机器授权示例。四套基线的 64 组模块搭配都能编译 |
| 迁移回退 | 维护版至 rc.1 的 14 条路径全部通过。224 组跨版本搭配中 144 组编译成功，80 组因已知历史接口差异按预期拒绝 |

v0.8.0 起的六个版本完成同库切换与回退。较早的八套基线完成 48 步隔离交接。重复导入结果一致，16 次带延期任务或死信的降级在创建目标库前被拒绝。14 次恢复各产生一条退出完成事件和一次业务效果。上述矩阵使用临时 SQLite 文件。测试允许复用已下载的候选包及历史依赖。

另用远端安装的 rc.1 和 rc.2 二进制分别在 SQLite、MySQL、Redis 单机和三主节点集群上验证跨版本交接。rc.1 写入并领取任务，rc.2 接手并写入新任务，rc.1 再次接手。四种后端均保留了状态、租约、队列顺序和到期边界。MySQL 不变租约在默认配置与 `clientFoundRows=true` 下各通过三轮测试。仅使用临时实例和合成数据。

### rc.2 发布前本地验收

2026-12-31，macOS arm64。先运行 `python3 scripts/check_consumer.py --preview`，随后在隔离副本中将八个模块统一为 `v1.0.0-rc.2`，按依赖顺序生成本地文件代理，再执行 `--candidate` 和 `--migration`。本节仅记录发布前使用本地候选包进行的验证。

| 项目 | 复验结果 |
|---|---|
| 冻结 | 分别对照 v0.10.2 和 rc.1，八个模块、十五个包的最低 Go 版本、公开快照与逐包 apidiff 均无差异 |
| 安装 | 10 个项目的清单、16 个校验和通过。八个独立模块项目及双引擎宿主在 Go 1.27.5 下关闭工作区，不使用本地替换，独立选版、只读竞态测试与模块校验全部通过。包内 227 份 Go 文件与工作区逐字节一致 |
| 工具链 | Go 1.25.8 根模块零外部依赖检查通过。rc.1、rc.2 两个独立根模块宿主均通过 12 组双向接口契约和 7 组跨包错误判定。在线检查 129 个外部模块版本，无撤回项入选 |
| 下载包回归 | SQLite、MySQL、miniredis、Redis 单机和三主节点集群各完成三轮 16 项契约。MySQL 不变租约在默认配置及 `clientFoundRows=true` 下各复验三轮。Fosite standalone 与 JWKS 缓存测试通过 |
| 小时级验证 | [六后端及 JWKS 缓存](STABILITY.md#v100-rc2-小时级实测)分别连续运行 3,600 秒。85,536 条流程、21,384 次重投、14,400 次缓存读取和 60 次强制刷新通过，见[采样记录](benchmarks/v1.0.0-rc.2-soak.txt) |
| 故障恢复 | 工作区 vet、竞态测试、PostgreSQL 的 16 项存储契约、跨连接池撤销及双引擎共享测试通过。SQLite 任务重启、Redis 提交回包丢失、PostgreSQL 同步备库提升和 Redis 持久化重启通过 |
| 原宿主 | rc.1 和三个 v0.10.x 版本在仅更新依赖后均用旧源码运行通过，四套基线共 64 种组合全部编译成功 |
| 迁移回退 | 14 条路径全部通过，六条同库、八条隔离。224 组组合中 144 组编译成功，80 组因已知历史差异按预期拒绝。16 次带延期或死信的降级在创建目标库前被拒绝。每条恢复路径各有一条退出完成事件及一次业务效果 |

迁移矩阵使用临时 SQLite 文件。另用两个独立宿主二进制，分别对 SQLite、MySQL、Redis 单机与三主节点集群执行 rc.1 写入并领取、rc.2 确认并写入新任务、rc.1 接手并确认。仅首次写入时建表，各次交接检查重复读取、队列计数、未到期租约、位置递增与到期清理边界。未访问生产数据，也没有演练生产拓扑切流。

## v1.0.0-rc.1 候选版验收

根模块和七个子模块使用同一候选版本。根标签为 `v1.0.0-rc.1`，子模块标签带目录前缀，例如 `storage/db/v1.0.0-rc.1`。在候选标签的检出目录运行以下命令。`--candidate` 检查八个模块和双引擎宿主，`--migration` 还会从 v0.10.2 开始逐版验证旧宿主。

```sh
python3 scripts/check_api.py
GOPROXY=direct python3 scripts/check_consumer.py --candidate
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

**远端复验**　2026-12-31，macOS arm64。八个候选版注释标签都指向 [2cad031](https://github.com/apus-run/authxly/commit/2cad0313da1eff535cf294686eb82caafd3149ff)。[发布提交的 GitHub Actions](https://github.com/apus-run/authxly/actions/runs/52922311690) 已通过。清理预演缓存后，使用 `GOPROXY=direct` 直连 GitHub 并核对每个标签、提交和来源。另用空模块缓存从 `https://proxy.golang.org` 下载。两个来源的八份模块清单、包内各文件和 16 个校验和均与预演一致。复验时，该代理上八个模块的 `@latest` 均解析到稳定版 v0.10.2。安装候选版须显式指定 `@v1.0.0-rc.1`。

| 验收项 | 结果 |
|---|---|
| 冻结检查 | 与 v0.10.2 的模块、包名、最低工具链、公开签名及逐包 apidiff 比对均无差异 |
| 独立安装 | Go 1.27.5 的八个独立模块项目和双引擎宿主通过只读竞态测试、实际选版及 `go mod verify`。关闭工作区，未使用本地替换。12 项远程签名子测试通过 |
| 根模块 | Go 1.25.8 的空项目只引入候选版根模块。16 项存储契约、12 组双向接口契约及 7 组跨包错误判定通过 |
| 下载包 | 根模块、KV、内存、Fosite standalone 通过。SQLite 和 miniredis 的存储契约各通过三轮。另复验发布等待取消、回滚顺序、读集复用、重启恢复、时钟回拨、重用撤族及 JWKS 缓存刷新 |
| 实际依赖 | 10 个项目在工作区外通过清单、校验和、vet 与竞态测试。在线核对 129 个外部模块版本，无撤回项入选。独立 Fosite 宿主自动选中 Ristretto `v1.0.2-0.20241022202106-25f8c5655365` |
| 旧宿主运行 | v0.10.0、v0.10.1、v0.10.2 的宿主仅更新依赖后，使用原源码运行授权、内省、退出故障及机器授权示例。三套基线的 48 组模块搭配都能编译 |
| 迁移回退 | 维护版至 v0.10.2 的 13 条路径全部通过。208 组跨版本搭配中 128 组编译成功，80 组因已知历史接口差异按预期拒绝 |

v0.8.0 起的五个版本完成同库切换与回退。较早的八套基线完成 48 步隔离交接。重复导入结果一致，16 次带延期任务或死信的降级在创建目标库前被拒绝。13 次恢复各产生一条退出完成事件和一次业务效果。测试允许复用已下载的候选包及历史依赖，仅操作合成数据和临时 SQLite 文件。

## v1.0.0-rc.1 本地冻结验收

2026-12-31，macOS arm64。基线为 [v0.10.2 发布提交](https://github.com/apus-run/authxly/commit/97c515d42a0226d628de2e8b6d131e23dd610856)。本轮保留全部生产 Go 源码、公开快照、模块路径、工具链下限和存储布局。变更集中在[冻结检查](API_FREEZE.md)、测试、CI 和文档。本节记录标签发布前的本地预演。

| 检查 | 结果 |
|---|---|
| 公开 API | 八个模块、十五个包的包清单、声明及编译器导出信息比对通过，逐包 apidiff 无差异。临时副本中给 Worker 添加私有切片后，原快照仍相同，语义比对正确拦截可比较性丢失。修改快照本身也会被拦截 |
| 宿主契约 | Go 1.25.8 根模块零外部依赖检查通过。两个独立项目分别引入 v0.10.2 和 RC，运行同一份[接口与错误测试](../ports_test.go)。12 组方法集及 7 组错误语义通过。另在临时副本中替换同文案的 ErrDenied，测试按预期失败 |
| 候选包 | 先用 `--preview` 演练，再在隔离副本中将内部版本统一为 `v1.0.0-rc.1` 并按依赖顺序重算校验和。十个项目的清单和八对校验和通过。`--candidate` 从本地文件代理安装八个模块及双引擎宿主，逐个核对版本、无替换、竞态测试及 `go mod verify`。未使用远端候选包 |
| 宿主升级 | v0.10.0、v0.10.1、v0.10.2 的宿主仅升级依赖后全部编译并实际运行种子数据写入、授权、内省、退出故障和服务授权示例。随后另起独立交接演练。v0.10.0 缺少的回退测试辅助代码由当前仓库提供 |
| 迁移与回退 | v0.1.x 维护版至 v0.10.2 共十三条路径，五条同库、八条隔离。208 组搭配中 128 组编译成功，80 组因已知历史接口差异预期拒绝。三个 v0.10.x 版本的 48 组全部通过。16 次延期任务或死信降级被拦截，每条恢复路径各有一次管理退出完成事件和一次业务效果 |
| 存储及提供方 | 候选包在内存、加密内存、SQLite、MySQL、miniredis、Redis 单机和三主节点 Redis Cluster 上各跑三轮契约。工作区 Go 1.27.5 vet、竞态测试、PostgreSQL 同步主备的 16 项契约、跨连接池撤权、双引擎共享及 Fosite standalone 通过 |
| 依赖 | 在线核对 129 个外部模块版本，没有撤回项入选。独立 Fosite 和双引擎宿主均核实了 Ristretto 选版，见[依赖记录](DEPENDENCIES.md) |

[协议基准](STORAGE_BENCHMARKS.md)记录了一次基线异常和完整对照复跑。此次迁移验收只操作合成数据和临时 SQLite 文件。小时级运行记录来自[接口冻结前的 v0.10.2 测试](STABILITY.md)。候选标签发布后的独立安装与迁移复验须单独记录。

## v0.10.2 接口冻结前验证

本节对应本地开发版 `v0.10.2-dev.0`。正式版 v0.10.2 的安装与回退方法见 §5。本次未更改模块路径、公开签名、数据库表或队列布局。

| 检查 | 结果 |
|---|---|
| 内省 | [校时证据与跨后端复现](STABILITY.md)解释上轮 MySQL 异常。回拨时读事务结束后至多等待 100 毫秒，重新校验一次。已消费刷新令牌的重用撤族独立验证，见[时钟测试](../clock_step_test.go) |
| 依赖 | [Ristretto 选版](DEPENDENCIES.md)改为上游伪版本，移除撤回例外。十个项目、129 个外部模块版本在线检查通过，实际选版没有撤回项。独立 Fosite 及双引擎宿主均选中同一提交 |
| 工具链 | macOS arm64。Go 1.25.8 根模块零依赖、vet 与竞态测试通过。Go 1.27.5 工作区 vet、竞态测试及 Fosite standalone 通过。[十五个包的快照](../PUBLIC-API.txt)与 v0.10.1 一致 |
| 独立安装 | 隔离文件代理下八个公开模块和双引擎宿主的九个空项目均通过，禁用工作区，复用第三方模块缓存。为节省磁盘，编译关闭调试符号 |
| 迁移回退 | 维护版到 v0.10.1 共十二套基线，192 组跨版本搭配中 112 组编译成功，80 组按预期拒绝。v0.10.0、v0.10.1 原宿主源码均可直接编译，32 组搭配全部通过 |
| 小时级稳定性 | [六后端及 JWKS 缓存](STABILITY.md)分别完成 3,600 秒竞态测试。85,472 条流程、21,368 次重投、14,400 次缓存命中和 60 次强制刷新均通过 |
| 数据交接 | 四条同库回退、八条隔离迁移均通过。16 次带延期任务或死信的降级在导入前被拒绝。十二次恢复分别只有一条退出完成事件和一次业务效果 |

## v0.10.1 冻结准备

开发版使用本地文件代理 `v0.10.1-dev.0`。对应标签及正式复验见页首历史报告。未改变公开类型或存储布局，已有 v0.10.0 部署可沿用原分区和宿主代码。切换时仍需停写并交接检查点，避免两代写入者同时工作。

| 检查 | 结论 |
|---|---|
| 接口 | [快照](../PUBLIC-API.txt)覆盖八个模块、十五个包，与 v0.10.0 一致。逐个模块安装并运行双引擎宿主，使用独立项目、关闭工作区、复用第三方缓存，核对实际版本与模块校验和 |
| 本地工具链 | macOS arm64。Go 1.25.8 根模块通过。Go 1.27.5 通过工作区 vet 与竞态测试、Fosite standalone 和三秒长测冒烟检查。为节省空间，工作区编译关闭调试符号，vet 同样使用 race 构建标签 |
| 补丁兼容 | v0.10.0 与开发版的 16 组搭配全部编译通过。更新依赖后，[迁移脚本](../scripts/migration.py)先原样编译旧宿主，再换用新宿主做读写演练。只读试用前后文件一致。切换后撤销授权，再回到旧宿主，核对两代令牌、检查点、回执和业务结果 |
| 历史回退 | 本机分两批跑完维护版至 v0.10.0 共 11 套基线。176 组混装中 96 组成功、80 组按预期因接口差异拒绝。最近三套同库交接，较早八套隔离迁移。16 次不安全降级均被阻止。11 次恢复各只有一条退出完成事件和一次业务效果 |
| 性能 | [SQLite 四并发对照](STORAGE_BENCHMARKS.md)吞吐量提升 23.93%，三个写阶段的 P99 下降。单并发吞吐和内省尾延迟未见显著变化 |
| 依赖 | [在线检查](DEPENDENCIES.md)覆盖 10 份模块清单和 129 个外部模块版本。上游 Fosite 的 Ristretto v1.0.0 撤回例外仍在，未放宽其他依赖的检查 |
| 故障验证 | [恢复与长测](STABILITY.md)记录 PostgreSQL 同步备库提升、Redis 持久化重启，以及两轮六后端并跑。首轮 MySQL 内省异常尚未定位，第二轮 14,400 条流程全部通过 |

冻结前复跑 `python3 scripts/dependencies.py`、`./verify.sh --workspace`、`python3 scripts/check_consumer.py --preview` 和[稳定性验证](STABILITY.md)。v0.10.1 当时遗留的 MySQL 并发内省和撤回依赖问题见上文 v0.10.2 记录。切换与回退演练限于临时 SQLite 文件，故障注入限于临时实例。

## v0.10.0 功能验收

本节保留 v0.10.0 发布前的本地预演和工作区验证。对应版本的正式复验见页首历史报告。

| 范围 | 结果 |
|---|---|
| 公开契约 | 领域类型和存储端口由 [model](../model) 和 [store](../store) 定义。根包指向内部包的类型别名由 87 个降至 0 个。八模块、十五个公开包的 [Go 类型快照](../PUBLIC-API.txt) 可复跑。官方提供方通过 [protocol.Engine](../internal/protocol/engine.go) 访问协议状态转换 |
| 构造与错误 | [Authority 测试](../authority_test.go)验证本地与外部目录、含切片的值类型存储及观察器包装、选项快照、空 Worker 和管理参数。无效配置与真正的认证拒绝可分别识别 |
| 独立接入 | 使用 `v0.10.0-dev.3` 临时文件代理。八个模块和第九个双引擎宿主分别在空 Go 项目中运行，关闭工作区，不使用 replace。预先复制第三方依赖缓存。验证独立交互、部分授权、路径型 issuer、远程签名、设备确认和退出 |
| 跨版本编译 | 维护版至 v0.9.0 共十套基线，每套 16 组混装，80 组编译成功，80 组因接口差异按预期拒绝。新版子模块会提升根模块版本。旧子模块不能直接搭配新根模块，使用的模块必须同步升级 |
| 同库升级 | [v0.9.0](../scripts/testdata/migration/rollback09_test.go) 和 [v0.8.0](../scripts/testdata/migration/rollback08_test.go) 分别在原 SQLite 分区执行旧版写入、新版试用、切换前回退、新版写入及撤销、旧版恢复。v0.9.0 还核对试用前后文件内容、登记版本、密钥、绑定、记忆同意与事件回执 |
| 隔离升级 | v0.7.0 和更早的八套基线通过 48 步切换与回退。重复导入结果一致，延期和死信触发的 16 次不安全降级全部被拒绝。十条路径恢复后各只有一条退出完成事件和一次业务效果 |
| 工具链 | macOS arm64，Go 1.25.8 通过根模块零外部依赖验收。Go 1.27.5 通过工作区 vet、竞态测试、PostgreSQL 16.15 同步主备与 Fosite standalone。性能样本见[对照报告](STORAGE_BENCHMARKS.md) |

### 接口冻结前的检查

1. 使用 `go run scripts/public_api.go | diff -u PUBLIC-API.txt -` 比较签名。新增名称、类型变化和移除入口均需单独解释。快照差异本身不判定语义兼容性。
2. 运行 `./verify.sh --workspace` 和 `python3 scripts/check_consumer.py --preview`。自定义存储运行 `storetest.Run`。新发布的 v0.10.x 和 v1.x 适配器需另用旧宿主源码复验，不能把本轮预期不兼容当作以后允许的退化。
3. 本轮迁移仅在临时 SQLite 文件运行。生产部署前复核真实分区、权限、密钥及队列交接。测试没有覆盖生产切流或存储故障切换。

## v0.9.0 功能验收

2026-12-31，macOS arm64。以下为发布前的本地文件代理 `v0.9.0-dev.4` 预演和工作区验证。正式版复验见 §5。

| 验收项 | 结果 |
|---|---|
| API-1、API-2 | [独立交互](../internal/providercheck/independent_test.go)在 Fosite、ZITADEL 两端使用路径型 issuer 完成登录、部分同意、换码和拒绝。只提供 cookie、只提供 verifier、错误 verifier、会话变化和重复恢复均被拒绝 |
| API-3 | [认证时间](../sso_test.go)覆盖正数 max_age 边界、未来时间和强制认证。Fosite [同秒判断](../contrib/fosite/contract_test.go)分别检查 login 和 none |
| API-4 | [设备流程](../internal/providercheck/rfc_extensions_test.go)申请 read write，只批准 read。限速、空范围、越权、重复提交和策略拒绝均经验证。[设备回归](../device_test.go)覆盖用户码重分配、审批与轮询期间的外部登记变化 |
| API-5 至 API-7 | 根包不再导出 Ledger 的 61 个方法。验证 [Admin 顺序投递和默认目录](../admin_ordered_test.go)、[拒绝原因与上游故障](../provider_test.go)。[快照](../PUBLIC-API.txt)包含公开别名的字段与方法 |
| 工具链 | Go 1.25.8 通过根模块检查。Go 1.27.5 通过工作区 vet 和竞态测试、PostgreSQL 16.15 同步主备与 Fosite standalone。依赖检查确认 internal/interaction 和 internal/ledger 不依赖 net/http。五个模糊测试入口各短跑 2 秒 |
| 独立宿主 | 禁用工作区，在空模块缓存下从文件代理安装八个公开模块和第九个双引擎宿主。无 replace，版本和校验和核对通过 |
| 版本选择 | 九套基线各检查 16 种组合，共 144 组。94 组编译成功，50 组因预期接口差异而拒绝。旧 Fosite、ZITADEL 和旧宿主需迁移源码，不能只更新根模块 |

**同库升级与回退**　v0.8.0 原宿主写入并冻结，新宿主只读试用，旧宿主恢复后再次停写。新宿主在同一数据库读取旧令牌与记忆同意，交接未完成任务，签发并撤销。最后由 [v0.8.0 回退宿主](../scripts/testdata/migration/rollback08_test.go)核对两代失效凭据、会话阻断、回执及重新授权。没有重建表或从备份恢复。

**隔离分区**　维护版到 v0.7.0 共八套基线通过 48 个切换与回退步骤，16 次延期任务和死信回退保护生效。每条路径两次导入的内容一致。九次恢复分别只产生一条管理退出完成事件和一次业务效果。演练仅操作临时、未加密、单命名空间 SQLite 文件。生产切换前须另行核对自定义存储、密钥和在途交互，见[迁移说明](../tasks/spec-authxly-api-migration.md#v090-升级与回退)。

**复跑**　使用 `./verify.sh --workspace`、`go run scripts/public_api.go | diff -u PUBLIC-API.txt -` 及 `python3 scripts/check_consumer.py --preview`。完整预演需要历史标签、已缓存的第三方依赖和旧版本模块。性能数据见[存储基准](STORAGE_BENCHMARKS.md)。

## v0.8.0 功能验收

| 验收项 | 证据 |
|---|---|
| STO-1、STO-5 | [并发契约](../storetest/concurrency.go)验证暂停回调时其他键能提交、缺失键变化后重读、交叉读写不会同时成功。旧版内存、SQLite 与模拟 Redis 均复现了阻塞 |
| STO-2 至 STO-4、STO-6 | [队列契约](../storetest/queue.go)覆盖回滚无消息、事务内读取、顺序游标、延期、并发领取、严格队首、超时和旧租约拒绝。[期限测试](../storetest/domain.go)覆盖替换期限、边界与无损时间范围 |
| STO-7 | [包装测试](../store_test.go)核对密文和跨命名空间隔离。[观测测试](../observe_test.go)核对最终尝试计数、协议事件入队与关闭记录 |
| 后端 | 同套契约直接运行在内存、SQLite WAL、PostgreSQL 16.15 同步主备的主库、MySQL 8.4.13、miniredis、Redis 8.12.2 单机和三主节点 Redis Cluster。集群覆盖 16,384 个槽，三个节点在同一临时容器，未演练故障切换 |
| 工具链 | Go 1.25.8 根模块零外部依赖检查，Go 1.27.5 全工作区 vet、竞态测试、PostgreSQL 回滚注入与 Fosite standalone 均通过。关闭 CGO 可构建 SQL 适配器 |
| 性能 | [协议基准](STORAGE_BENCHMARKS.md)对照 v0.7.0，五种后端、一与四并发，每组三轮，共 60 组有效样本。记录各阶段 P99、额外回调次数与吞吐，包含 SQLite 尾延迟回退 |

**独立预演**　使用本地文件代理 `v0.8.0-dev.2`，8 个独立安装项目和第九个双引擎宿主无 replace、关闭工作区，全部通过。旧 SQL 和 Redis 适配器与新版 KV 端口不兼容，须同步升级。维护线、v0.2.0、v0.3.0、v0.4.0、v0.5.0、v0.6.0、v0.6.1、v0.7.0 共验证 128 组混装结果，48 个切换与回退步骤、16 次队列回退保护检查。每轮恢复仅产生一次退出完成事件和一次业务效果。演练仅使用临时 SQLite 清单，旧凭据需重新申请。正式模块复验见 §5。

**复跑**　使用 AUTHXLY_MYSQL_DSN、AUTHXLY_REDIS、AUTHXLY_REDIS_CLUSTER 指向可丢弃的测试数据集。集群地址用逗号分隔。再运行 `AUTHXLY_PG=1 ./verify.sh --workspace`。省略对应环境变量会跳过相应真实后端。使用 `python3 scripts/check_consumer.py --preview` 复跑独立预演。

## v0.7.0 功能验收

| 范围 | 验收用例 |
|---|---|
| TXC-1 至 TXC-4 | [授权链](../lineage_test.go)覆盖来源剩余 60 秒、策略给 1 小时、第三跳与超限、范围收窄、撤销来源凭据或父授权、刷新族撤销与重用、并发撤销、在存储重试间撤销来源或 actor |
| TXC-5 和 TXC-6 | [Fosite HTTP](../internal/providercheck/rfc_extensions_test.go)核对实际 expires_in、策略请求、直接换发无 act、两次委托嵌套 act、第四跳 invalid_grant 以及祖先失效后内省只返回 inactive |
| GC-1 至 GC-3 | [清理清单](../storage/memory/retention_test.go)在队列排空后推进时钟并检查底层剩余键。[长期与短期记录](../retention_test.go)验证 30 天期限不挡住 24 小时记录、旧参与方回填和会话屏障保留。沿用已有最小堆 |
| GC-4 至 GC-6 | [上游状态](../contrib/oidcclient/client_test.go)覆盖到期前与精确边界清理，默认 HTTP 客户端超时 10 秒。[事件开关](../retention_test.go)验证共享分区切换、保留积压和继续生成退出任务 |
| CLI-1 至 CLI-4 | [安全纪元](../epoch_test.go)覆盖配置扩展、收窄与恢复、停用和类型切换、显式撤权与陈旧写入。[旧目录](../registry_test.go)覆盖不提供纪元的兼容路径。[双引擎](../internal/providercheck/compare_test.go)与 [Fosite 刷新](../internal/providercheck/p1_m2_test.go)验证兼容编辑后内省、刷新和授权码重用 |

**工作区复验**　Go 1.25.8 根模块零外部依赖检查、Go 1.27.5 全工作区 vet 与竞态测试通过。覆盖 SQLite、miniredis、PostgreSQL 同步主备和 Fosite standalone。重点用例另用竞态模式重复 8 轮。[链深基准](STORAGE_BENCHMARKS.md)只衡量内存读取。

**独立预演**　使用本地文件代理 `v0.7.0-dev.0`，8 个模块和双引擎宿主关闭工作区且无 replace，全部通过。七套基线核对 112 组混装结果。旧 Fosite 与新根模块的 PublishExchange 返回值不兼容。v0.6.0 与 v0.6.1 在同一测试分区分别完成旧版写入、新版升级、[父链和纪元检查](../scripts/testdata/migration/lineage_test.go)与旧版恢复。旧版恢复前显式撤销新版派生授权。其余五条路径通过 30 个切换回退步骤和 10 次队列降级保护检查。预演使用临时 SQLite 分区。正式模块复验见 §5。

## v0.6.1 功能验收

| 需求 | 回归证据 |
|---|---|
| WRK-1 至 WRK-3 | [调度测试](../worker_schedule_test.go)使用假时钟验证连续处理 1,000 条积压且无需等待轮询。模拟持续 HTTP 500，后通道在第 0、1、3、7 秒尝试，事件队列照常排空。另测退避封顶、成功重置、Backlog 和取消原因 |
| WRK-4 | [重试测试](../worker_retry_test.go)在每轮重建 Worker，验证会话结束和后通道通知按同一策略延迟、到期前不重试、当批其余任务继续执行。MaxAttempts 为 1 时两类退出任务仍可重试 |
| WRK-5 和 WRK-6 | [丢弃死信](../discard_test.go)验证 issuer、队首 ID、重复请求和存储重试下只上报一次。[默认日志](../observe_test.go)验证分类字段、错误文本隔离和日志处理器 panic |
| REG-1 至 REG-3 | [目录切换](../registry_observer_test.go)覆盖单侧及多层观测、旧 External 标记、记忆同意、登记版本变化、独立存储、加密与命名空间。另有[内省回归](../internal/tokenhttp/refresh_test.go)和[自定义包装说明](SPEC.md#31-每个实例选择一个客户端目录) |

**跨版本检查**　使用临时 SQLite 文件，分别以 v0.6.0 与本地工作区构建宿主。旧版在协议存储单侧启用观测后签发三类凭据并记录同意，新版移除包装后能读取并完成刷新。会话结束和通知首次失败后，恢复旧版及原包装组合，旧宿主可继续消费两项待办。回退时改动旧版的包装组合会影响其目录判定，详见[回退限制](../tasks/spec-authxly-api-migration.md#v061-升级与回退)。

**本地复跑**　Go 1.25.8 根模块通过零外部依赖检查。Go 1.27.5 通过全工作区 vet、竞态测试、PostgreSQL 同步主备及 Fosite standalone。调度、观测、目录切换、投递与 HTTP 内省的重点用例在竞态模式下连续运行 25 轮。

**独立预演**　使用隔离的本地文件代理打包 `v0.6.1-dev.0`，预先复制第三方依赖缓存。关闭 Go 工作区且不使用 replace，8 个模块和双引擎宿主通过。v0.1.x 至 v0.5.0 五套宿主通过 80 组版本组合检查、30 个切换和回退步骤、10 次队列降级保护检查。正式模块复验见 §5。

## v0.6.0 功能验收

[领域存储](SPEC.md#6-事务与存储) 的根模块以 Go 1.25.8 单独验收，工作区使用 Go 1.27.5。发布前使用隔离缓存和本地文件代理验证模块组合。正式模块的复验命令见 §5。

| 范围 | 验收方法 |
|---|---|
| 领域模型 | [生命周期契约](../storetest/domain.go) 检查消费、激活、刷新链唯一性、撤销、保留期、回滚和重复调度。[管理端](../admin_grants_test.go) 验证交集筛选、游标与批量撤销 |
| 后端 | 内存、加密和命名空间组合、SQLite WAL、miniredis 与 PostgreSQL 同步主备直接运行工厂形式的 storetest。第三方实现可用 `ax.AppendEvent` 对接 Worker |
| 协议 | `AUTHXLY_PG=1 ./verify.sh --workspace` 覆盖静态检查、竞态测试、双引擎与 PostgreSQL 事务回滚。另跑 Fosite standalone。短刷新族验证兑换与轮换响应时长 |
| 独立安装 | `python3 scripts/check_consumer.py --preview` 使用本地文件代理和隔离模块缓存，关闭 go.work，不使用 replace。覆盖 8 个模块和双引擎宿主。远端复验使用 `--released` |
| 升级与回退 | 基线为维护线 v0.1.x 以及 v0.2.0、v0.3.0、v0.4.0 和 v0.5.0。每条路径 16 组混装解析、6 个切换阶段、延期与死信两次拒绝回退检查。共 80 组版本组合、30 个切换阶段和 10 次回退保护检查。参见[切换要求](../tasks/spec-authxly-api-migration.md#v060-接入与回退) |
| 性能 | [内存签发与 48 组存储负载](STORAGE_BENCHMARKS.md) 分开计量。未使用真实 Redis、MySQL 或生产数据 |

## v0.5.0 功能验收

下表列出本版本的重点行为和验证边界。开发时用 `go.work` 组合本地源码，正式模块通过独立宿主复验。

| 行为 | 验证范围 |
|---|---|
| 事件投递 | [Outbox 用例](../outbox_test.go)覆盖退避时点、坏事件让行、投递预算、死信和按原 ID 重投。[SQLite 重启测试](../storage/db/outbox_test.go)关闭后重新打开数据库，复核死信恢复和 issuer 归属 |
| 观测 | [Observer 用例](../observe_test.go)检查 HTTP 状态、存储重试只上报一次、回调 panic 隔离、结构化日志不包含测试敏感值 |
| 远程签名与地址 | [双引擎 TLS 用例](../internal/providercheck/remote_test.go)组合两个提供方、三种签名算法、根地址和租户地址，验证发现故障、签名故障、恢复、JWKS、ID Token 和 at_hash。使用进程内签名回调模拟 KMS，未调用云 KMS。机器入口验证 RFC 8414，示例检查路径隔离与默认端口 |
| 全量回归 | 使用 `AUTHXLY_PG=1 ./verify.sh --workspace` 跑 vet、竞态测试、SQLite、miniredis 和 PostgreSQL 同步主备，另跑 Fosite standalone。跨进程签名失败与事务回滚后重试通过 |
| 仓库外消费 | [安装脚本](../scripts/check_consumer.py) 关闭工作区，在空 Go 项目逐个安装实际模块，再使用公开接口运行双引擎对照套件 |
| v0.4.0 宿主回退 | 在隔离 SQLite 分区验证旧宿主编译、重新授权、待办交接与回退。另用冻结分区的两个副本分别生成延期和死信事件，验证旧版导入前拒绝这两种状态 |
| 存储 | [基准报告](STORAGE_BENCHMARKS.md)包含四个后端的 48 组数据，每组三轮。无真实 Redis 集群、MySQL 或生产流量测试 |

升级演练使用本地 Git 标签 v0.1.3、v0.2.0、v0.3.0 和 v0.4.0 的宿主源码。独立宿主的依赖由 Go 解析，版本和回退边界见 §5。

## 1. 核心验收矩阵

下表记录当前源码的测试覆盖，已发布版本见 [§5.3](#53-正式版本安装验收)。双引擎指 Fosite 和接入 Authxly Ledger 的 ZITADEL OP。测试使用本地 TLS 服务或直接调用 HTTP 处理器模拟请求。

| ID | 验收目标 | 测试入口与实际覆盖 |
|---|---|---|
| A01 | OIDC 授权码登录 | [TestCompare](../internal/providercheck/compare_test.go) 两个引擎均完成换码、ID Token 验签、nonce 与 UserInfo 主体核对 |
| A02 | 纯 OAuth 授权 | [TestMemoryFlow](../contrib/fosite/flow_test.go) Fosite 的 `read` 范围取得访问令牌，无 ID Token，访问 UserInfo 失败 |
| A03 | 两个 RP 共享登录 | [TestSSOM14](../internal/providercheck/sso_test.go) 访问第二个 RP 不重复登录，分别授权 |
| A04 | 同浏览器多标签页 | [TestSSOM14](../internal/providercheck/sso_test.go) 两个交互按相反顺序批准，各自保留原请求 |
| A05 | 强制重新认证 | [TestSSOM14](../internal/providercheck/sso_test.go) 验证 `prompt=login` 下旧会话被拒，更新 `AuthTime` 与 `ReauthenticatedFor` 后可恢复。[TestIdentitySatisfiesAuth](../sso_test.go) 单测覆盖 `max_age=0` |
| A06 | 静默授权 | [TestSSOM14](../internal/providercheck/sso_test.go) 未登录或缺少同意时不展示 UI。[TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 验证已记住同意时可静默换码 |
| A07 | 拒绝同意 | [TestCompare](../internal/providercheck/compare_test.go) 的 `deny` 检查 `access_denied`、原 state、无 code 及重复拒绝失败 |
| A08 | 未登记回调与重复参数 | [TestClientBoundary](../contrib/fosite/provider_test.go) 拒绝其他回调。[TestMemoryFlow](../contrib/fosite/flow_test.go) 检查重复回调返回 400 且无 Location |
| A09 | 确认前变更客户端版本 | [TestCompare](../internal/providercheck/compare_test.go) 的 `revision` 与 `external-revision` 在两个引擎分别使用同库和外部目录，展示同意页后仅更新版本。旧请求被拒绝，无重定向、无授权通知。新请求只签发一次授权并完成换码、验签和 UserInfo 校验 |
| A10 | 策略拒绝与部分范围 | [TestPartialConsent](../internal/providercheck/interaction_test.go) 对照双引擎策略裁剪和用户选择。 [TestPolicyAllowAndDeny](../contrib/authzly/adapter_test.go) 覆盖范围、受众和依赖错误。[TestCompare](../internal/providercheck/compare_test.go) 的 `policy-before` 检查兑换前撤权 |
| A11 | 依赖不可用 | [TestDependencyOutages](../internal/providercheck/outage_test.go) 在双引擎的授权、确认、换码、UserInfo、内省、撤销、退出及 JWKS 路径注入故障，验证脱敏和不交付凭据，区分提交前取钥失败与提交后清理失败。[TestSSOM14](../internal/providercheck/sso_test.go) 验证登录服务恢复后可继续原交互。[刷新测试](../internal/providercheck/hardening_review_test.go) 另验 Fosite 原刷新令牌可用 |
| A12 | 同码并发和重用 | [TestCompare](../internal/providercheck/compare_test.go) 的 `concurrent` 只允许一次成功。[TestFlow](../contrib/fosite/flow_test.go) 用 PostgreSQL 双进程检查重用撤权 |
| A13 | 事务回滚与提交结果未知 | [TestUpdateCommitUnknownAndUpdateOnce](../store_test.go) 检查回执。[TestServiceUnknownCommit](../contrib/fosite/service_test.go) 检查只提交一次、503 和无凭据 |
| A14 | 签发期间撤权 | PostgreSQL [TestFlow](../contrib/fosite/flow_test.go) 在写提交前设置会话阻断。[TestRevokeAcrossPools](../contrib/fosite/revoke_pg_test.go) 检查跨连接池可见性 |
| A15 | 内省受众隔离 | [TestCompare](../internal/providercheck/compare_test.go) 的[资源端点断言](../internal/providercheck/services_test.go) 检查错误受众只返回 `active=false` |
| A16 | 撤销隔离 | [TestCompare](../internal/providercheck/compare_test.go) 的[资源端点断言](../internal/providercheck/services_test.go) 检查非持有客户端不能撤销、重复撤销幂等、另一令牌仍有效 |
| A17 | 当前设备退出 | [TestSSOM14](../internal/providercheck/sso_test.go) 当前会话的两个 RP 令牌失效，另一台设备的会话仍有效 |
| A18 | 结束宿主会话失败 | [TestSSOM14](../internal/providercheck/sso_test.go) 返回 503 后保留阻断与待办，重试不影响新会话 |
| A19 | 主体禁用后恢复 | [TestCompare](../internal/providercheck/compare_test.go) 的 `manage` 检查旧授权不复活 |
| A20 | 跨租户隔离 | [TestMultiIssuerRouterIsolation](../examples/multi_issuer_test.go) 检查 Host 白名单和同名键分区。[TestShared](../internal/providercheck/compare_test.go) 在第二个命名空间执行授权管理 |
| A21 | 签名密钥轮换 | [TestRotatingKeySetZeroRestartLifecycle](../keys_test.go) 检查分阶段切换。[TestZitadelOverlap](../internal/providercheck/rotation_test.go) 检查新旧验证公钥共存 |
| A22 | 发现文档与端点一致 | [TestDiscoveryCapabilities](../internal/providercheck/discovery_test.go) 对照双引擎的授权类型、响应类型、Basic 认证、S256 与可选能力，验证 ZITADEL 自定义 scope、端点及原生 OP 不受影响。[TestFositeDefaultGrants](../internal/providercheck/p1_m2_test.go)、[TestServiceOnly](../contrib/fosite/service_test.go) 和 [扩展测试](../internal/providercheck/rfc_extensions_test.go) 验证默认、机器及可选流程 |
| A23 | 事件和错误脱敏 | [TestOutboxDeliveryAndRedaction](../recovery_test.go) 检查事件内容，[错误响应测试](../internal/providercheck/hardening_review_test.go) 检查依赖错误未透传。宿主日志另行审查 |
| A24 | 消费失败与重启恢复 | [TestOutboxRestart](../storage/db/outbox_test.go) 用 SQLite 文件跨进程验证消费回调报错和写入后未确认即退出。前者可立即重试，后者在租约到期时恢复。重投保留原事件 ID 和队列顺序，`UpdateOnce` 保证同库业务写入只提交一次，后续事件可正常出队 |
| A25 | 浏览器绑定、CSRF、Origin | [TestLogoutServiceEndToEnd](../internal/ssohttp/ssohttp_test.go) 检查缺少 Origin、错误 CSRF 和缺少 Cookie。[TestSSOM14](../internal/providercheck/sso_test.go) 检查跨浏览器批准、恢复 CSRF 与重放失败 |
| A26 | 精确过期边界 | [TestClockBoundariesAndConfirmationCleanup](../recovery_test.go) 检查交互、授权码、令牌和登录到期时失效，[TestClientSecretHashAndOverlapRotation](../client_test.go) 检查凭据到期边界 |

### 1.1 刷新、设备授权、令牌交换与 DPoP 回归

[§5.4 的维护版](#54-维护版迁移基线)已包含这些 P0 修复，存量凭据处理见 [SPEC §10](SPEC.md#10-事件与恢复)。下表按工作区源码复验。正式版的切换要求见 [SPEC §6.2](SPEC.md#62-第一阶段迁移边界)。

| 场景 | 验收证据 |
|---|---|
| 刷新族撤销 | [TestRefreshGrantLifetime](../refresh_test.go) 将时钟推进到授权记录清理后，验证正常刷新族仍可用，清理前后主动撤销、两条换码路径的授权码重用、旧记录撤销均持续生效。[TestExpiredRefreshHasNoEffectBeforeCleanup](../refresh_test.go) 验证过期凭据不能撤销后继令牌 |
| 刷新范围 | [TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 验证移除 `profile` 后 UserInfo 不再返回姓名。[扩展端到端测试](../internal/providercheck/rfc_extensions_test.go) 验证移除 `openid` 后返回 401，原访问令牌和刷新族范围不变 |
| 设备与交换 | [TestCheckedDeviceRedemption](../device_test.go) 验证策略拒绝及提交前退出。[TestDeviceClientRevision](../device_test.go) 和 [TestExternalDeviceRevision](../device_test.go) 验证本地及外部目录更新后，旧申请无法继续批准或轮询签发。[TestGrantRegistration](../contrib/fosite/provider_test.go) 在客户端认证期间更新登记，验证 PAR 和设备申请拒绝旧版本，重试可成功。[TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go) 验证无效设备记录不签发、收窄令牌用于交换时的范围、受众隔离与撤销归属。清理后复查已撤销令牌，并以一枚未撤销的令牌作对照 |
| DPoP 记录时机 | 同一扩展测试覆盖授权码、刷新、设备、交换和机器授权。客户端认证失败后同一证明仍可用于合法请求，成功消费后再次使用被拒绝 |
| 交换边界与清理 | [TestExchangeDecisionBounds](../exchange_test.go) 核对策略结果的受众和范围。[TestExchangeCleanupAtScheduledTime](../exchange_test.go) 检查交换授权与令牌按期删除 |
| 提交结果未知 | [TestRefreshUnknownCommit](../refresh_test.go) 检查轮换失败不交付授权、已提交的撤销仍生效。扩展端到端测试在设备申请、交换签发和 DPoP 写入提交后模拟回执丢失，要求 503 且无凭据 |

### 1.2 第一阶段工作区验收

| 行为 | 回归测试 |
|---|---|
| 单一目录 | [TestClientRegistry](../registry_test.go) 对照静态与账本目录，检查密钥、未知客户端、切片隔离和空白名单。[TestServiceOnly](../contrib/fosite/service_test.go) 验证无关的账本登记不会覆盖静态目录 |
| 强类型授权 | [TestTypedGrantIsAuthoritative](../registry_test.go) 在协议数据与账本冲突时检查主体、受众、实际范围、刷新上限及归属。越界轮换失败后原凭据仍可用 |
| 创建与消费请求 | [TestRequestRegistrationRevision](../registry_test.go) 在同库和外部目录复核登录、PAR、设备请求的登记版本。[TestPARCommitUnknown](../par_test.go) 检查消费回执丢失后不返回请求，也不允许重复消费 |
| 版本与白名单 | [TestExternalRegistryRevision](../registry_test.go) 检查登录、PAR、批准与拒绝、静默同意、访问和刷新，并确认漏传外部目录时凭据不可用。[TestGrantTypesAreExplicit](../registry_test.go) 和 [TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go) 检查实例已启用但客户端未获准的授权类型 |
| 签发与目录故障 | [TestDynamicServiceClient](../contrib/fosite/service_test.go) 验证策略执行期间版本变化后不签发机器令牌。[TestExchangeOnlyClient](../contrib/fosite/provider_test.go) 验证静态客户端可只登记交换目标受众。[TestDependencyOutages](../internal/providercheck/outage_test.go) 验证换码、UserInfo、内省和撤销遇到目录故障时返回 503，包括提交结果未知与拒绝同时发生的情况 |
| 外部目录完整流程 | [TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 只在外部目录登记，检查换码、公共客户端不附赠刷新令牌、撤销、退出回跳、目录故障或缺少版本后的重试、仅向新地址投递及无目标时的跳过统计。[TestConsentReadFailure](../internal/ssohttp/interaction_test.go) 检查历史同意读取失败后不覆盖原记录 |
| 退出地址复查 | [TestRegistryLogoutRecheck](../internal/providercheck/registry_test.go) 在两个引擎覆盖静态地址、提交前撤下地址、停用及目录故障。协议库中残留相同地址也不回退 |

### 1.3 第二阶段存储验收

[storetest.Run(t, fresh)](../storetest/suite.go) 仅依赖公开接口，在临时命名空间写入测试数据。第三方为每个子测试提供可丢弃的独立实例，直接验收其领域实现。内存、加密与命名空间组合、SQLite、miniredis 和临时 PostgreSQL 均运行同一套测试。

| 行为 | 回归证据 |
|---|---|
| 存储契约 | [内存与包装](../storage/memory/memory_test.go)、[SQL](../storage/db/db_test.go)、[Redis](../storage/rdb/rdb_test.go) 和 [TestPostgresStore](../contrib/fosite/pg_test.go) 检查快照、切片隔离、写后读、删除、回滚、取消、panic 后释放锁、回调报错不重放、命名空间、缺失键并发创建和单次消费 |
| 回滚与重试 | 测试用 `storetest.RetryOnce` 仅在确认完整回滚后再次尝试。[TestRetryOnceRequiresCleanRollback](../retry_test.go) 检查清理失败后不重试。[TestRetryDiscardsCandidate](../retry_test.go) 验证撤销、过期、其他消费者领取及客户端版本变化。[TestCleanupRetryCountsOnlyCommittedRemoval](../storage/memory/memory_test.go) 验证清理只统计已提交的删除。[TestDPoPProofVerificationAndReplayProtection](../dpop_test.go) 复核重试时证明期限。[上游登录测试](../contrib/oidcclient/client_test.go) 验证重试时重新检查登录状态有效期 |
| 对外交付 | [TestCompare](../internal/providercheck/compare_test.go) 的 `retry` 在两个引擎完成换码与 UserInfo，断言授权通知一次、事件序列无重复。`lost-ack` 和 ZITADEL 的 `lost-ack-cleanup` 检查回执丢失后返回 503、无凭据、原授权码不能再用且换码事件仅一次。退出与消费回执见 [TestUnknownLogoutResult](../retry_test.go) 和 A24 |
| 租约和回执 | [队列契约](../storetest/queue.go) 检查过期租约和旧持有者无法确认。[TestLostCommitReply](../storage/rdb/rdb_test.go) 在 miniredis 写入后丢弃回执，验证提交结果未知且没有自动重发 |

[TestReadDiscardsInvalidSnapshot](../retry_test.go) 验证失效的快照不会交付已读数据或把冲突误报为记录不存在。账本及双引擎通过测试包装模拟重试和回执丢失。v0.8.0 使用后端各自的冲突校验及有界重试。

### 1.4 第三阶段交互验收

两个提供方使用同一个 [UI 工厂](../internal/providercheck/interaction_test.go) 完成登录、恢复、批准和拒绝。工作区和独立宿主使用相同的行为测试。

| 行为 | 工作区验收 |
|---|---|
| 部分授权 | [TestPartialConsent](../internal/providercheck/interaction_test.go) 使用同一个 `FormUI` 请求 `openid profile email`，策略移除 `email`，用户只选 `openid`。核对通知、换码范围、ID Token 的认证事实、内省和 UserInfo。两端都只记住选择的范围。策略放宽不能追加未展示范围，策略撤回后旧令牌失效 |
| 范围上限 | [TestPolicyScopeIntersection](../provider_test.go) 检查交集、越界与既有令牌的完整权限要求。[TestApproveScopes](../registry_test.go) 检查账本拒绝空、重复、越界及缺少 `openid` 的选择。Fosite 的 [TestOfflineConsentSelection](../internal/providercheck/hardening_review_test.go) 检查单独离线同意及刷新不能恢复未选范围 |
| 浏览器与恢复 | [TestSSOM14](../internal/providercheck/sso_test.go) 验证登录、强制重新认证、错误 CSRF、重复恢复、新旧交互隔离与跨浏览器拒绝。[TestP2M3UpstreamOIDCFederation](../internal/providercheck/m3_upstream_test.go) 走上游回调与同源恢复。[TestInteractionBinding 和 TestFormUI](../interaction_test.go) 检查重复字段、多个 Origin、表单上限、零值跳转、离线确认和错误映射 |
| 原生回调 | [TestCompare](../internal/providercheck/compare_test.go) 覆盖自定义 OP 路径。双引擎的 `lost-ack-consent` 检查确认已提交但回执丢失时不跳转、不通知、不可再提交。ZITADEL 先确认后签发，确认后不可再次展示或提交。未接入账本的原生 OP 保留独立登录处理器 |

**本地验证通过**　Go 1.25.8 根模块检查、Go 1.27.5 工作区全量检查、PostgreSQL 主备与 Fosite 独立模式均通过。把双引擎测试复制到仓库外的临时目录后，显式引用本仓库的 `go.work`，公开接口用例通过。以下命令复跑本阶段重点用例。

```sh
go test -race -count=3 ./internal/providercheck -run 'TestPartialConsent|TestSSOM14|TestOfflineConsentSelection'
go test -race -count=3 ./internal/providercheck -run '^TestCompare$/^(fosite|zitadel)$/^lost-ack-consent$'
```

**迁移验证**　见 [§5.5](#55-旧宿主迁移与回退演练)。工作区的本地替换不参与独立宿主测试。

### 1.5 第四阶段验收

[第四阶段迁移表](../tasks/spec-authxly-api-migration.md#第四阶段必改项)列出了宿主改动。以下为开发及发布前的验证范围，正式模块复跑命令见 §5。

| 范围 | 验收结果 |
|---|---|
| 公开接口 | [TestNamedEndpoints](../internal/providercheck/assembly_test.go) 检查 Fosite 11 个端点与 ZITADEL 账本模式 10 个端点，含自定义 URL、交互页、退出和原生回调。每个端点只装配一次。重复路径、空处理器和不支持的配置在启动时拒绝 |
| 管理与任务 | [TestAdminWorker、TestWorkerIssuerAndCancellation、TestWorkerRetries](../worker_test.go) 验证批次上限、回调幂等、旧事件签发方校验、取消和失败重试。两个引擎用 Admin 撤销授权、停用主体。Fosite 单独构造设备服务和后通道通知 |
| 工作区 | Go 1.25.8 根模块检查和 Go 1.27.5 工作区检查通过，包括 go vet、竞态测试、临时 PostgreSQL 主备、SQLite、miniredis 与 Fosite standalone |
| 独立预演 | 在临时文件代理中使用 `v0.4.0-dev.0`，八个模块安装项目与一个双引擎项目通过。各宿主均关闭工作区，不使用 replace。临时版本不写入用户的模块缓存 |
| 迁移与回退 | 分别从 v0.3.0、v0.2.0 和维护版迁移，共 48 组混装检查、18 个运行步骤。旧版 Fosite 和 ZITADEL 依赖已移除的 Provider 接口，必须与根模块同步升级。每次切换导入 38 条长期记录，恢复交接 53 条。退出完成事件和业务效果各一次 |

预演使用 Git 已跟踪的本地 Go 源码。需先备齐第三方依赖、旧版 Go 模块和本地 Git 标签 `v0.1.3`、`v0.2.0`、`v0.3.0`。演练使用隔离 SQLite 分区并重新授权，不验证在线原库滚动升级。正式版使用八个独立的 Go 模块标签。

## 2. 提供方能力矩阵

ZITADEL 一列仅指使用 [`*zitadel.Storage`](../contrib/zitadel/storage.go) 的适配路径。直接挂载其他原生 OP 存储的行为取决于原生配置。「未接入」只表示 Authxly 适配层未提供对应能力。

| 能力 | `fosite.New` | `fosite.NewService` | ZITADEL 适配路径 |
|---|---|---|---|
| OIDC 授权码、S256、UserInfo | 支持 | 无浏览器路由 | 支持，要求 openid 和 nonce |
| 纯 OAuth 授权码 | 支持 | 不支持 | 不支持，要求 openid |
| 公共客户端 | 支持 | 不支持 | 仅 Basic 机密客户端 |
| `client_credentials` | 配置 `AllowService` | 唯一授权类型 | 未接入 |
| 内省与撤销 | `ResourceAuth` | `ResourceAuth` | `ResourceAuth`。关闭时从发现文档移除，路径返回 404 |
| RP 发起退出 | `EndSession` | 不支持 | `EndSession`。关闭时从发现文档移除，路径返回 404 |
| 宿主交互、部分授权、记忆同意 | `UI` 与可选 `Consents` | 不支持 | 同 Fosite，批准后经原生回调 |
| 刷新轮换、离线授权、后通道退出 | 按配置启用 | 不支持 | 未接入 |
| 客户端目录 | 静态配置或 `ClientRegistry` | 仅机密客户端 | `ClientRegistry` 生成原生客户端，限 Basic 授权码 |
| 动态密钥与扩展声明 | 活跃签名器须为 RSA 私钥，支持 ID Token 和 UserInfo 扩展声明 | 无 OIDC 签名与声明 | `WithKeySet` 提供动态 JWKS，保留原生签名器。扩展声明接入 UserInfo |
| 设备授权、令牌交换、PAR、JAR | 按配置启用 | 不支持 | 未接入 |
| DPoP | 仅令牌端点证明校验与防重放 | 同左 | 未接入 |

DPoP 校验成功后仍签发 Bearer。完整的发送方约束不在上述能力范围内。上游 RP 和资源中间件是独立模块或包，可分别运行[联合登录测试](../internal/providercheck/m3_upstream_test.go)与[资源服务测试](../resource/resource_test.go)。

## 3. 模块与依赖

下列版本取自各模块的 `go.mod`，表示 Go 工具链要求。模块自身的发布版本见 §5.3。

| 模块 | Go | 主要依赖或限制 |
|---|---|---|
| [根模块](../go.mod) | 1.25.0 | 仅标准库，包含 `resource`、`providertest`、`storetest`、`storage/kv`、`storage/memory` |
| [storage/db](../storage/db/go.mod) | 1.27 | Gala DB 与 GORM。自动化使用 SQLite 和可选 PostgreSQL |
| [storage/rdb](../storage/rdb/go.mod) | 1.27 | Gala Redis，测试使用 miniredis |
| [contrib/authnly](../contrib/authnly/go.mod)、[contrib/authzly](../contrib/authzly/go.mod) | 1.27.5 | 分别对接宿主会话与授权策略 |
| [contrib/oidcclient](../contrib/oidcclient/go.mod) | 1.27.5 | go-oidc 和 oauth2 |
| [contrib/fosite](../contrib/fosite/go.mod) | 1.27.5 | Ory Fosite 与 go-jose，测试还使用存储和宿主适配相关依赖 |
| [contrib/zitadel](../contrib/zitadel/go.mod) | 1.26.0 | ZITADEL OIDC 与 go-jose |
| [examples](../examples/go.mod)、[internal/providercheck](../internal/providercheck/go.mod) | 1.27.5 | 仓库内示例和跨引擎测试，使用本地替换，不单独发布 |

## 4. 部署与回退检查

[§5.5](#55-旧宿主迁移与回退演练)记录旧宿主升级、跨代混装和 SQLite 隔离演练。正式发布前按[迁移方案 §8](../tasks/spec-authxly-api-migration.md#8-验收与发布)复核最终版本依赖。生产切换前仍须在目标环境完成[分区交接、回退和恢复演练](../tasks/spec-authxly-api-migration.md#7-数据交接切流与回退)。

- 在目标环境验证实际数据库、隔离级别、Redis 拓扑和故障切换。真实 MySQL 和 Redis Cluster 已有存储契约及长测样本。尚未覆盖 MySQL 主备、Redis 哨兵或集群故障切换。
- 上线前检查存储迁移、命名空间、签名密钥与宿主会话引用的可用性。切换引擎或恢复备份时保留撤权状态和验证旧令牌所需的公钥。详见[存储契约](SPEC.md#6-事务与存储)与[事件和恢复](SPEC.md#10-事件与恢复)。
- 真实浏览器跨域行为、代理配置、RP 本地退出和外部协议认证需单独验收。表中的测试通过不代表已取得认证。

## 5. 复跑与发布

### 5.1 自动化验收复跑

从仓库根目录执行。普通 `go test ./...` 只遍历当前 Go 模块。[verify.sh](../verify.sh) 始终关闭工作区检查根模块零依赖。当前分支用 `--workspace` 联调子模块并逐模块运行只读 `go vet` 和竞态测试。使用 `./verify.sh` 关闭工作区复核各模块。用 `--preview` 验证整组本地接口，正式版本的独立宿主验证见 §5.3。全量运行需备齐对应 Go 工具链和依赖，SQLite 测试需要 CGO 与 C 编译器。

```sh
./verify.sh --root-only
./verify.sh --workspace
AUTHXLY_PG=1 ./verify.sh --workspace
python3 scripts/check_consumer.py --preview
(cd contrib/fosite && go test -mod=readonly -tags standalone -race -count=1 ./...)
```

[双引擎测试](../internal/providercheck/go.mod)通过本地替换组合当前源码。`--workspace` 还会用当前源码复验两套[退出故障测试](../scripts/testdata/logout_test.go)。核对发布版本的实际依赖与退出行为，请按 §5.2 在独立项目中复验。

带 `AUTHXLY_PG=1` 的命令包含全量检查。[临时主备脚本](../contrib/fosite/run.sh)要求以普通用户运行，PATH 中有 `initdb`、`pg_ctl`、`psql`、`pg_basebackup` 和 `openssl`，本地端口 55439、55440 空闲。默认运行跳过需要临时 PostgreSQL 的用例。

[消融脚本](../scripts/ablation.py)独立于上述流程。`python3 scripts/ablation.py --list` 列出当前用例，`python3 scripts/ablation.py` 在临时副本逐项复跑。它只针对根包和 `resource` 的指定断言，不覆盖完整引擎或外部部署。检查失败时需区分断言失败与构建错误。

按[公开接口冻结约定](API_FREEZE.md)核对八个公开模块时，在仓库根目录运行以下命令。脚本从固定发布提交提取基线，不覆盖已提交文件。

```sh
python3 scripts/check_api.py
```

脚本读取工作区编译器导出数据，覆盖八个公开模块。它检查公开名称、签名、类型归属、结构体字段、标签和方法，同时限制官方适配器对内部包的引用。

### 5.2 子模块发布与验证

按根模块、存储、配套适配器、提供方的顺序更新内部版本与校验和。各子模块的 Git 标签带目录前缀。公开模块不能依赖本地替换或占位版本。最后同步仓库示例、对照测试和 [README](../README.md#安装与能力范围)。发布前在隔离文件代理中预演，发布后下载并核对每个模块的来源、版本及校验和。

### 5.3 正式版本安装验收

以下 §5.3 至 §5.5 对应稳定版 v0.10.2。复跑使用该标签下的脚本和示例。当前正式版请使用[验证命令](API_FREEZE.md#验证)。

根模块与七个公开子模块统一使用 `v0.10.2`，例如数据库适配器标签为 `storage/db/v0.10.2`。脚本从 [Fosite 清单](../contrib/fosite/go.mod)读取目标版本并检查各模块的内部依赖。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --released
```

- 每个模块在独立空项目执行 `go get`、只读竞态测试、版本核对和 `go mod verify`。根模块运行 [storetest](../scripts/testdata/store_test.go)，两个提供方运行退出故障测试，Fosite 另运行机器授权示例。
- 第九个项目使用公开 API 复跑[独立交互](../internal/providercheck/independent_test.go)、远程签名与路径型 issuer、命名端点、双引擎对照、部分授权、离线同意、上游登录、A22、内省、撤销、退出、授权扩展、重试和提交结果未知等场景。所有独立项目关闭工作区，不复制仓库的模块清单、校验文件或本地替换。
- 仅复验指定模块可追加目录，如 `. contrib/zitadel`。候选版使用其对应源码和 `--candidate`，历史结果见 [RC.2 记录](https://github.com/apus-run/authxly/blob/2faddc30a4426bd55aae7fa0b6ef3da544fa1772/docs/RELEASE_CANDIDATE.md#54-候选版安装验收)。

**正式版复验**　2026-12-31，macOS arm64。八个注释标签均指向 [97c515d](https://github.com/apus-run/authxly/commit/97c515d42a0226d628de2e8b6d131e23dd610856)。[发布提交的 GitHub Actions](https://github.com/apus-run/authxly/actions/runs/52916636142) 通过工作区检查、接口比对、依赖检查与竞态冒烟测试。

发布前使用隔离文件代理预演。清理预演缓存后，确认常规 Go 缓存中尚无 v0.10.2，使用 `GOPROXY=direct` 从 GitHub 获取正式包，逐项核对来源、标签和提交。另用空模块缓存从 `https://proxy.golang.org` 下载八个模块。两种来源的包内文件、清单和 16 个校验和均与预演一致。以下测试允许复用已下载的正式包及历史依赖。

| 验收项 | 结果 |
|---|---|
| 独立安装 | Go 1.27.5 在八个独立模块项目和一个双引擎宿主完成安装、只读竞态测试、选版及校验。均关闭工作区且不使用本地替换。另核对 12 项远程签名子测试 |
| 最低工具链 | Go 1.25.8 空项目仅引入根模块，16 项存储契约通过 |
| 下载包 | 根模块、KV、内存及 Fosite standalone 通过。SQLite 与 miniredis 的 16 项存储契约各通过三轮。时钟回拨、已用刷新令牌重用撤族、JWKS 缓存命中和强制刷新均通过三轮竞态测试 |
| 依赖与接口 | 独立 Fosite 宿主选中 `v1.0.2-0.20241022202106-25f8c5655365`，未出现撤回提示。十个项目在工作区外通过清单、校验和、vet 与竞态测试。在线检查覆盖 129 个外部模块版本，无撤回项入选。十五个公开包的类型快照与 v0.10.1 一致 |

[Fosite 缓存依赖](DEPENDENCIES.md)使用未撤回的上游 Go 伪版本。独立安装后在宿主中运行 `GOWORK=off go list -m -retracted -json github.com/dgraph-io/ristretto` 核实实际选版。

### 5.4 维护版迁移基线

以下为升级前的 `v0.1.x` 组合。`--migration` 用这张表确定维护版宿主依赖，其余十一个基线分别锁定全套 v0.2.0、v0.3.0、v0.4.0、v0.5.0、v0.6.0、v0.6.1、v0.7.0、v0.8.0、v0.9.0、v0.10.0 和 v0.10.1。

2026-12-30，macOS arm64。每个模块使用单独的空 Go 项目，关闭工作区，不复制仓库的 `go.mod`、`go.sum` 或本地替换。使用 `GOPROXY=direct`，允许 Go 复用下载缓存。结果不代表第三方模块代理已同步。

| 模块 | 正式版本 | 标签对应提交 | 外部项目结果 |
|---|---|---|---|
| `github.com/apus-run/authxly` | `v0.1.3` | [cae5822](https://github.com/apus-run/authxly/commit/cae5822275434c44857f19673f7523c84acfd2b0) | Go 1.25.8 编译根包与 `resource`，20 项回归测试通过，无第三方依赖 |
| `storage/db` | `v0.1.0` | [e4a54d2](https://github.com/apus-run/authxly/commit/e4a54d2910923aa6cb5b1530e87384fbef742a46) | 安装、编译通过 |
| `storage/rdb` | `v0.1.0` | `e4a54d2` | 安装、编译通过 |
| `contrib/authnly` | `v0.1.0` | [06cd74a](https://github.com/apus-run/authxly/commit/06cd74a6b82dd43a6552d6e7fad2e72be211cda1) | 安装、编译通过 |
| `contrib/authzly` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/fosite` | `v0.1.3` | [8fc0cbe](https://github.com/apus-run/authxly/commit/8fc0cbec24632698c5a984c523c6247b206779d7) | 安装、编译、机器授权示例、退出故障和扩展端到端测试通过 |
| `contrib/oidcclient` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/zitadel` | `v0.1.1` | [a8dace4](https://github.com/apus-run/authxly/commit/a8dace4d581807584132cd4b72d20a649162d2db) | 安装、编译和退出故障测试通过 |

使用 Go 1.27.5 逐个验收表中八个模块，`go get`、`go test -mod=readonly`、`go mod verify` 和版本核对均通过。此次仅发布根模块和 Fosite，其他六个公开模块沿用原标签。

**维护版回归**　§5.1 的 PostgreSQL 主备全量检查和 Fosite 独立模式竞态测试均通过。发布前用本地文件代理预演，发布后在新的空项目从远端复验。两次解析的根模块和 Fosite 校验和一致。根模块项目用 Go 1.25.8 运行刷新、设备、交换、DPoP 和存储测试。Fosite 项目用 Go 1.27.5 运行 [TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go)，核对刷新范围、设备授权、交换受众和 DPoP 记录时机。两个项目均无本地替换。

**退出故障验收**　两个独立项目分别只安装 [Fosite](../scripts/testdata/fosite/provider_test.go) 或 [ZITADEL](../scripts/testdata/zitadel/provider_test.go)，Fosite 选中根模块 `v0.1.3`，ZITADEL 保持 `v0.1.2`。[TestLogoutFailure](../scripts/testdata/logout_test.go) 验证了以下行为。

- 登录查询故障时，退出页和提交确认均返回 503，不重定向、不泄露底层错误、不调用 `EndSession`。服务恢复后原确认仍可使用。
- `EndSession` 失败时返回 503，重复提交确认返回 403。宿主调用两次 `RetryLogout`，仅首次重新执行 `EndSession`。

**历史依赖**　旧版 Fosite 适配器安装时可能提示 Ristretto v1.0.0 已撤回。v0.10.2 的选版和验证方式见[依赖记录](DEPENDENCIES.md)。

### 5.5 旧宿主迁移与回退演练

基线为 [§5.4](#54-维护版迁移基线) 的维护版组合、全套 v0.2.0、v0.3.0、v0.4.0、v0.5.0、v0.6.0、v0.6.1、v0.7.0、v0.8.0、v0.9.0、v0.10.0 和 v0.10.1。目标版本取自 Fosite 的根模块依赖。需本地 Git 标签 `v0.1.3`、`v0.2.0`、`v0.3.0`、`v0.4.0`、`v0.5.0`、`v0.6.0`、`v0.6.1`、`v0.7.0`、`v0.8.0`、`v0.9.0`、`v0.10.0`、`v0.10.1`、SQLite 所需的 CGO 工具链及 Python 的 `sqlite3` 模块。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

[检查脚本](../scripts/migration.py)在临时目录里创建独立 Go 项目。所有宿主均关闭工作区，不使用 `replace`。脚本实际编译并核对 Go 选中的模块版本。只有匹配预期接口错误的混装失败才通过检查，下载或环境故障不能算作兼容性结论。

**正式版复验**　2026-12-31，十二条迁移与回退路径均通过。每条核对 16 种模块搭配，共 192 组。112 组编译成功，80 组因预期接口差异拒绝。v0.10.1 和 v0.10.0 的 32 组全部成功，两个版本的旧宿主直接提升依赖后均可原样编译。其余十条路径各八组编译成功、八组按预期拒绝。

四条同库路径均恢复成功。八套隔离基线完成 48 步切换与回退，重复导入内容一致。16 次带延期任务或死信的降级均在创建目标库前被拦截。十二条路径恢复后各产生一条退出完成事件和一次业务效果。

**同库升级**　[v0.10.1 和 v0.10.0](../scripts/testdata/migration/rollback10_test.go)、[v0.9.0](../scripts/testdata/migration/rollback09_test.go) 和 [v0.8.0](../scripts/testdata/migration/rollback08_test.go) 分别使用一份临时 SQLite 数据库，依次执行旧版写入、新版只读试用、旧版回退、新版写入与撤销、旧版恢复。交接时仅允许一个进程访问分区。v0.10.0 和 v0.10.1 还需分别原样编译旧宿主代码并通过各自的 16 组跨模块编译。

**隔离分区迁移**　v0.7.0 及更早版本的八套基线各检查 16 组混装。SQL 表和 Redis 键布局已改变，v0.7.0 和更早版本均使用新分区。脚本先调用新宿主的 Migrate 创建空表，再将旧版事件、会话结束、后通道和死信队列转换为原生队列。任务按原顺序重新编号，保留业务标识并核对两次导入的内容。生产系统必须按[存储迁移指南](../tasks/spec-authxly-api-migration.md#v080-存储升级与回退)实施独立的数据清点与交接。

每条隔离路径核对 12 行长期记录和转换后的队列，写入后恢复核对 47 行旧格式记录。八条路径共 48 步，重复导入的结果必须一致。

**切换与恢复**　[正式版演练宿主](../scripts/testdata/migration/host_test.go)通过 Fosite HTTP 处理器发起 PKCE 授权与换码，使用合成客户端、宿主会话、上游绑定和临时 SQLite 文件。每步停止前一个进程，交接时只读来源分区。按白名单导入两次，逐键比对内容，保留客户端版本、凭据、停用状态、会话阻断、账号绑定、退出任务及原事件回执。旧记忆同意和协议凭据不继承。维护版按测试清单补齐授权类型，回退时核对后移除。v0.2.0 至 v0.7.0 的登记已包含授权类型，双向交接均原样保留。

| 场景 | 结果 |
|---|---|
| 切换前回退 | 新版试运行未改变试用分区。恢复原宿主时原检查点通过，旧访问、刷新和机器令牌仍有效。已退出及待退出会话仍被阻断 |
| 切换后运行 | 旧访问、刷新、机器令牌内省均不活跃，旧授权码、刷新凭据、设备码和 PAR 均无法兑换。有效会话重新申请 `read write`，用户仅批准 `read`，访问与刷新令牌内省均仅返回 `read`。禁用主体不能授权。待退出会话只结束一次，后通道任务保留原 ID，事件重投未重复写入业务数据 |
| 写入后恢复 | 原分区不能通过最新检查点。旧二进制改用从最新状态导入的新分区。两代旧凭据均失效，最新撤销和业务写入保留，新会话可以重新授权 |

**队列回退边界**　新版写入后，测试从冻结分区创建两个独立副本，让 Worker 分别产生一条延期事件和一条死信。八套隔离基线共 16 次检查均应在创建目标库前拒绝降级。六步正常回退仍使用原冻结分区。v0.5.0 已支持退避和死信，演练仍统一采用保守规则。生产回退前需先处理或独立封存。

**退出验收**　RC.1 在管理端撤销后交给旧程序恢复，曾观察到两条不同 ID 的 `session.ended`。管理端撤销后能在交接前查到待办，旧程序恢复后恰好一条完成事件、一次业务效果。即使宿主去重成功，多发事件也会使验收失败。[TestAdminLogoutHandoff](../recovery_test.go) 和 [TestLegacyLogoutMarker](../recovery_test.go) 覆盖宿主失败、重启、重复确认及旧待办。详见 [SPEC §9](SPEC.md#9-撤权与退出)。

脚本只处理固定测试清单和未加密的 SQLite 测试表。它不连接生产系统，也不验证真实网关、跨库切换、密钥轮换、缓存失效或生产流量容量。
