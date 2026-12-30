# Redis 事务存储

`storage/rdb.New` 接收宿主管理的 Gala `rdb.Provider`。用 `WithPrefix` 选择独立的物理前缀，默认值为 `authxly`。使用权威主库、禁止逐出，禁止自行给记录设置 Redis TTL。Worker 在事务内清理到期记录和二级索引。

## 事务与队列

- 每个逻辑键使用独立 Redis hash，包含值、版本和可选期限。缺失同样进入读集。每次新增读取会先在同一 Lua 调用中校验既有观察。View 只调用一次，出现冲突时丢弃全部结果。
- Update 在本地暂存改动，提交脚本先比较所有版本，再写入记录、到期索引和队列。已确认的版本冲突有界重试。应用返回错误或取消时放弃本次写入。
- 每个分区的键共享 `{prefix:hex(namespace)}` 哈希标签。不同命名空间可以分散到不同槽。同一队列的两个有序集合分别索引提交顺序与可领取时间，包含租约到期时间。脚本在提交时为追加项分配队列位置。领取、释放、删除会同步更新索引。
- 提交使用 Gala `script.NoRetry` 发送一次 EVAL。回执丢失按 ErrCommitUnknown 处理，先核对权威状态。必须使用原生客户端，禁止钩子自行重发。ClusterClient 设置 `MaxRedirects: -1`，Sentinel 的 FailoverClusterClient 设置 `MaxRetries: -1`。
- 保持事务短小，读集越大校验成本越高。Lua 脚本执行期间会占用所在节点，避免超大批次。预留内存并独占前缀，禁止其他程序修改内部数据类型。故障切换后仍需核对[恢复检查点](../../docs/SPEC.md#10-事件与恢复)。

v0.8.0 移除了全分区写入租约、WithLockTTL 和 ErrLockLost。旧的单 hash 数据布局不能直接复用。停止全部旧写入器后按[迁移说明](../../tasks/spec-authxly-api-migration.md#v080-存储升级与回退)改用新前缀。

## 验证

在工作区执行 `go test -race -count=1 ./storage/rdb/...`。默认运行 miniredis 和丢失回执测试。设置 AUTHXLY_REDIS 追加单机实例测试。设置 AUTHXLY_REDIS_CLUSTER 追加集群测试，地址以逗号分隔。仅使用可丢弃的测试库。测试会保留随机分区中的数据。
