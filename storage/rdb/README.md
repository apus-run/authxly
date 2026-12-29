# storage/rdb

基于 Gala `components/rdb`（`Provider`）的通用 Redis `authxly.Store` 适配器，复用 Gala 的连接与生命周期管理，支持单机、哨兵及 Redis Cluster。

## 实现语义

- **同 slot 存储**：数据 Hash（`{prefix}:kv`）与写租约锁（`{prefix}:lock`）共享 `{prefix}` hash-tag，确保 Redis Cluster 下单脚本多键原子执行。
- **写事务隔离**：`BeginTx` 获取带随机 token 的租约锁并缓冲写入，`Get` 支持读己之写，`Commit` 通过单条 Lua 脚本原子校验租约、执行所有 `HDEL`/`HSET` 并释放锁（租约超时丢失时拒绝提交并返回 `ErrLockLost`）。
- **无锁读**：`Get` 与 `View` 直接读取已提交的 Hash 字段，不阻塞写事务（注意：`View` 为逐键无锁读，不提供跨键 MVCC 快照）。

## 验证

```sh
cd storage/rdb && go mod tidy && go vet ./... && go test -race -count=1 ./...
```
