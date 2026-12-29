# Redis 事务存储

`storage/rdb.New` 接收宿主管理的 Gala `rdb.Provider`。宿主负责初始化连接与关闭。默认前缀为 `authxly`，用 `WithPrefix` 为需要独立写锁的存储指定不同前缀。

| 操作 | 行为 |
|---|---|
| `Get` / `View` | 逐键读取已提交值，不获取写锁。多次读取可能跨越一次提交，不提供跨键快照 |
| `BeginTx` | 同一前缀的写入共享租约，默认 10 秒，可用 `WithLockTTL` 调整。事务内先读本地暂存的改动 |
| `Commit` | Lua 脚本检查租约、应用写入并释放锁。`{prefix}:kv` 与 `{prefix}:lock` 使用相同的 Redis Cluster 哈希标签 |
| `Rollback` | 放弃暂存写入，仅在租约仍属于本事务时释放锁 |

失去租约时，直接调用 `Commit` 会返回 `ErrLockLost`。通过 `authxly.Update` 执行时，提交错误还会带有 `ErrCommitUnknown`。按[提交结果处理规则](../../docs/SPEC.md#8-错误与提交结果)处理，避免重复签发。

从仓库根目录运行 [miniredis 契约测试](rdb_test.go)。实际哨兵切换和集群故障恢复需要单独联调。

```sh
(cd storage/rdb && GOWORK=off go vet -mod=readonly ./... && GOWORK=off go test -mod=readonly -race -count=1 ./...)
```
