# v1.0.0 公开接口冻结

本轮保留 [v0.10.2](https://github.com/apus-run/authxly/commit/97c515d42a0226d628de2e8b6d131e23dd610856) 的公开接口。候选版到 v1.0.0 正式版期间，连兼容性新增也要先重新评估冻结范围。八个模块已统一到 `v1.0.0-rc.2`。使用候选版时请显式指定该版本，最新稳定版仍为 v0.10.2。

## 正式版发布前验证

`v1.0.0` 沿用 rc.2 的公开接口与存储格式。发布前用 `--preview` 在本地文件代理中选择目标版本。发布时再统一八个模块的版本与校验和。预演结果见[正式版验收记录](RELEASE_CANDIDATE.md#v100-发布前验收)。

从 rc.1 升级时需同时核对[rc.2 的兼容边界](#rc2-的兼容边界)。从 rc.2 升级无需修改宿主源码或重建表。切换前停写并交接检查点，回退时继续使用已包含最新撤权、队列和幂等回执的分区。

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
- 从 v0.10.x 升级可沿用宿主源码和原分区。切换时停写、交接检查点并确认在途任务。回退时保留最新撤销、回执和业务结果。更早版本按[迁移指南](../tasks/spec-authxly-api-migration.md)处理。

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

[冻结检查](../scripts/check_api.py)从固定提交提取基线。它先核对包清单、当前快照和工作区重新生成的签名，再用固定版本的 `golang.org/x/exp/cmd/apidiff` 逐包比较编译器导出信息。工具安装在临时目录。任一声明变化、语义差异或工具失败都会阻止检查通过。仅更新快照无法消除与基线的差异。修改私有字段也可能破坏可比较性，进而使宿主无法继续把该类型用作 map 键。

[独立宿主验证](../scripts/check_consumer.py)关闭工作区，检查实际选版、模块校验和及执行结果。`--preview` 在临时文件代理中使用待发布版本，覆盖独立安装和全量迁移。rc.2、rc.1 和 v0.10.x 宿主先只升级依赖，用旧宿主源码编译并运行授权、机器授权示例及退出测试，然后在另一个临时目录完成正式切换和回退。旧版本缺少的交接探针由本仓库提供。

在候选标签的检出目录执行以下命令，远端安装及迁移结果见[候选版验收记录](RELEASE_CANDIDATE.md#v100-rc2-候选版验收)。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --candidate
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

冻结检查以当前平台、默认构建标签和工作区的依赖选择为准。它不能证明所有平台、第三方实现或生产数据都能无损切换。自定义存储还需运行 `storetest.Run` 并在目标拓扑演练恢复。若确需变更冻结接口，先记录受影响宿主、源代码替换、数据交接和回退办法，再更新候选基线并重新验收。
