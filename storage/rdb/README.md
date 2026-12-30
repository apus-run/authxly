# Redis 事务存储

`storage/rdb.New` 接收宿主管理的 Gala `rdb.Provider`。宿主负责连接和关闭。使用指向权威主库的连接，所有访问同一批数据的实例须使用相同前缀。默认前缀为 `authxly`，`WithPrefix` 可隔离不同数据集。

| 操作 | 行为 |
|---|---|
| `View` | 读取期间持有与写入相同的租约，回调只执行一次。结束时检查并释放自己的租约，失效时丢弃快照 |
| `Update` | 先读事务内的暂存改动。提交时 Lua 脚本核对租约持有者，原子应用写入和删除并释放锁。回调报错或取消时放弃暂存改动 |
| `DeleteExpired` | 在一次写事务中按全局预算清理领域记录和索引，物理清理由宿主定时调度 |
| 租约失效 | 已确认失去租约时返回 `ErrLockLost`，可用 `errors.Is(err, authxly.ErrConflict)` 判断。无法确认提交结果时返回 `ErrCommitUnknown`，不能自动重放写操作 |

写入使用 Gala 的 `script.NoRetry` 直接发送一次 Lua 脚本。避免回执丢失后重发脚本，导致已提交的写入被误判为租约冲突。请使用 Gala 提供的原生客户端，禁止钩子重发命令。ClusterClient 设置 `MaxRedirects: -1`，使用 Sentinel 的 FailoverClusterClient 时设置 `MaxRetries: -1`。不支持自定义命令包装器或流水线代替原生客户端执行提交。

同一前缀的读写串行。默认租期 10 秒，使用 `WithLockTTL` 调整。保持回调短小，网络操作和宿主回调放在事务外。`{prefix}:kv` 和 `{prefix}:lock` 使用同一 Redis Cluster 哈希标签。租约不能保证故障切换后数据不回退，部署前按 [SPEC](../../docs/SPEC.md#10-事件与恢复) 验证恢复方案。

在开发分支仓库根目录运行 `go test -race -count=1 ./storage/rdb/...`。测试使用 miniredis，覆盖[共享存储契约及租约失效](rdb_test.go)。真实哨兵、集群和主从切换需单独验收。
