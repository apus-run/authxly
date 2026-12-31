# Authxly

Authxly 是可嵌入 Go 应用的 OAuth 2.0、OpenID Connect 和 SSO 协议库。宿主提供账号、会话、授权策略和页面。根模块只使用 Go 标准库，协议引擎和持久存储按需引入。

> **v0.9.0 开发版**　安装命令指向正式版 [v0.8.0](https://github.com/apus-run/authxly/tree/v0.8.0)。本分支示例采用新接口，在工作区运行 `./verify.sh --workspace` 验证。请先阅读[迁移说明](tasks/spec-authxly-api-migration.md#v090-升级与回退)。

Fosite 和 ZITADEL 账本适配器共用 [Interactions](interactions.go) 和[同一套宿主页](examples/hostui.go)。策略先裁剪可选范围，用户再选择批准范围。记忆同意和离线授权均需显式选择。

## 安装与能力范围

按需选择下列模块。根模块要求 Go 1.25.0，子模块的最低版本见[模块清单](docs/RELEASE_CANDIDATE.md#3-模块与依赖)。

```sh
# 保护业务 API，或只使用协议核心
go get github.com/apus-run/authxly@v0.8.0

# 按需安装提供方或上游 OIDC 客户端
go get github.com/apus-run/authxly/contrib/fosite@v0.8.0
go get github.com/apus-run/authxly/contrib/zitadel@v0.8.0
go get github.com/apus-run/authxly/contrib/oidcclient@v0.8.0
```

| 业务需求 | 从这里开始 |
|---|---|
| 保护业务 API | [`resource.Middleware`](resource/middleware.go) 验证 Bearer 令牌，内层用 `RequireScopes` 检查权限范围。可接入[在线内省](resource/introspect.go)或自己的验证器 |
| 通过上游 OIDC 登录 | [`oidcclient.New`](contrib/oidcclient/client.go) 创建客户端，`StartLogin` 发起登录，`CompleteCallback` 验证回调。宿主按 `(Issuer, Subject)` [绑定账号](contrib/oidcclient/linker.go) |
| 仅给服务签发令牌 | [`fosite.NewService`](examples/service_test.go) 只启用 `client_credentials`，返回标准 `http.Handler` |
| 用户授权、SSO 或混合授权 | [`fosite.New`](examples/mount.go) 装配提供方，登录、同意和退出页面见[宿主示例](examples/hostui.go) |
| 复用已有 ZITADEL OP | [`zitadel.New`](contrib/zitadel/provider.go) 保留原生路由。接入 Authxly 授权状态时，按[装配顺序](docs/SPEC.md#22-zitadel)接入存储和浏览器绑定 |

迁移时按[旧入口替换表](tasks/spec-authxly-api-migration.md#6-旧入口替换表)更新客户端登记和存储实现。请勿混用不同次版本的模块。设备批准通过 `fosite.NewDevices` 单独装配。

启用退出时，登录查询故障返回 503，原确认仍可使用。若 `EndSession` 失败，改由宿主[重试结束会话](docs/SPEC.md#9-撤权与退出)。

两个引擎的可选能力不同，选型时请查看[能力矩阵](docs/RELEASE_CANDIDATE.md#2-提供方能力矩阵)。Fosite 的 DPoP 开关只校验令牌请求的证明并防重放。访问令牌仍为 Bearer，未绑定证明密钥。

## 接入登录与同意页面

两个提供方都可以使用 `deps.Browser.UI = ax.FormUI("/interaction", render)`。宿主[渲染登录和同意页面](examples/hostui.go)，库处理浏览器绑定、表单提交和跳转。使用自己的表单协议时，按[自定义交互说明](docs/SPEC.md#42-浏览器授权)直接调用 `Interactions`。

### 独立登录与同意

内置表单使用 `FormPrompt`。自建登录中心可通过 `ax.NewInteractions(cfg.Issuer, cfg.Audience, deps)` 处理登录和同意，无需构造 HTTP 请求。两端共享 issuer、受众、存储和客户端目录。默认目录就在当前 Store 内。

宿主用 `Get(ctx, id)` 读取 `Prompt`，根据 `Kind` 渲染页面。提交时从可信宿主会话取得 `Identity`，调用 `Login`、`Approve` 或 `Deny`。仅向做出决定的浏览器返回 `Completion.ResumeURL`。完整流程见[双引擎测试](internal/providercheck/independent_test.go)和[交互契约](docs/SPEC.md#42-浏览器授权)。

## 运行机器授权示例

在仓库根目录执行下列命令，无需数据库或上游身份服务。

```sh
(cd examples && go test -mod=readonly -count=1 -run '^Example_service$' -v .)
```

[完整示例](examples/service_test.go)用临时凭据发起一次 HTTP Basic 请求，断言返回 `200 no-store`。实际接入时换成持久化 `Store`、自己的机密客户端和 `ServiceConfig.Allow` 策略。无需登录页面、回调地址或签名密钥。只有配置 `ResourceAuth` 才同时提供内省和撤销。

## 装配 HTTP、管理和后台任务

两个引擎都返回标准 `http.Handler`。下例使用 Fosite 和本地客户端目录。假设 `store` 已按租户和引擎隔离，`cfg` 配置了 issuer、受众和密钥，`browser` 提供了登录、会话查询、策略和页面。`limit` 是现有的 HTTP 中间件。

```go
admin, err := ax.NewAdmin(cfg.Issuer, store)
if err != nil {
    return err
}
deps := ax.Dependencies{
    Store: store, Browser: browser,
}
h, err := fosite.New(cfg, deps, func(ep ax.Endpoint, next http.Handler) http.Handler {
    if ep == ax.EndpointToken || ep == ax.EndpointIntrospect {
        return limit(next)
    }
    return next
})
if err != nil {
    return err
}
mux.Handle("/", h)
```

中间件只在端点启用时装配。示例中的内省还需配置 `deps.Tokens.ResourceAuth`。整个入口可直接用 `ax.Wrap`，见[组合示例](examples/composition.go)。避免记录凭据、查询串和表单。

管理员调用 `admin.RevokeSession(ctx, ref)` 时，库先阻断会话并登记待办。用同一实例的 `admin.Worker(ax.WorkerConfig{EndSession: browser.EndSession})` 构造任务。已有调度器可调用 `RunOnce(ctx)`，否则由宿主启动 `Run(ctx)`。构造时不会启动 goroutine。v0.6.1 中，Run 为各队列独立调度，满批成功后立即继续，出错默认退避。不同队列的回调可以并发执行。详见[管理与任务示例](usage_test.go)及[重试约定](docs/SPEC.md#10-事件与恢复)。

## v0.6.0 领域存储

一次用户授权对应一份 `Grant`。授权码、访问令牌和刷新令牌都是 `Token`，各自保存实际范围和到期时间。登录、同意和退出确认共用 `Interaction`。机器令牌只关联客户端。

```go
store := kv.Namespace(memory.New(), "https://id.example")
admin, err := ax.NewAdmin("https://id.example", store)
if err != nil {
    return err
}
q := ax.GrantQuery{Subject: "alice", ClientID: "web", Limit: 20}
for {
    page, err := admin.Grants(ctx, q)
    if err != nil {
        return err
    }
    for _, grant := range page.Grants {
        showGrant(grant)
    }
    if page.Next == "" {
        break
    }
    q.Cursor = page.Next
}
```

示例中的 `showGrant` 由宿主管理页提供。按 `page.Next` 翻页，空筛选不返回任何授权。批量撤销使用 `admin.RevokeGrants`。接入自定义存储可直接实现 [Store](store.go)，或通过 [storage/kv](storage/kv/kv.go) 复用内置索引与过期清理。详见[事务契约](docs/SPEC.md#6-事务与存储)。

## v0.7.0 授权生命周期

- **令牌交换**　换发令牌的期限受直接来源限制，默认最多三跳。撤销来源令牌、授权或刷新族后，后续内省会沿父链判定派生令牌失效。委托身份由账本记录，见[交换约定](docs/SPEC.md#52-fosite-可选能力)。
- **客户端管理**　扩展客户端权限会更新 Revision，保留既有授权的原范围。要永久吊销一个本地客户端的全部授权，使用 `admin.RevokeClientGrants(ctx, id)`。见[登记与授权](docs/SPEC.md#31-每个实例选择一个客户端目录)。
- **数据回收**　Worker 清理已到期的授权和会话参与方。上游登录客户端在独立分区调用 `client.Cleanup(ctx, limit)`。事件默认记录，调用 `admin.SetEventRecording(ctx, false)` 可关闭该分区后续事件写入，已入队任务仍需处理。

## v0.8.0 存储和任务

领域操作和队列共用一次提交。通过 `tx.Enqueue` 写入任务，`tx.Claim` 领取租约，处理完成后用新事务确认。严格顺序投递等待队首，普通领取可越过延期或已租用的任务。外部调用始终放在事务之外。见[队列接口](internal/ledger/queue.go)和[存储契约](docs/SPEC.md#6-事务与存储)。

各实例共享同一权威后端。不相交写入可以并发执行，写回调可能因已回滚的存储冲突而重跑。第三方实现使用 `storetest.Run` 验证。使用 `scripts/bench.sh --protocol` 复测批准、换码、刷新与访问令牌检查，见[协议基准](docs/STORAGE_BENCHMARKS.md)。

## 运行与集成

- **事件投递**　`admin.Worker` 自动退避，多次失败后转入死信队列。`admin.Outbox(ctx)` 查看积压，`admin.DeadLetter(ctx)` 查看队首，修复消费端后调用 `admin.Requeue(ctx, letter.Event.ID)`。重投保留原事件 ID。确认无需再投递时用 `admin.Discard(ctx, letter.Event.ID)` 永久删除队首死信。需要严格先进先出时使用 `admin.DeliverOrdered`。[调度与迁移](docs/SPEC.md#10-事件与恢复)
- **观测**　使用 `obs := ax.LogObserver(logger)` 或自定义 `ax.Observer`。用 `obs.Store(store)` 包装存储一次并复用，把 `obs.Middleware` 放在端点中间件最外层，把 `obs` 传给 `WorkerConfig.Observer`。[示例](observe_test.go)
- **远程签名**　用 `ax.NewRemoteKey` 绑定版本化公钥和带上下文的回调，交给 `ax.NewRotatingKeySet`。两个引擎都通过 `deps.KeySet` 使用。参见[签名约定](docs/SPEC.md#7-签名密钥与声明)。
- **多租户**　可配置 `https://id.example/t/acme`。挂载完整路径，给每个 issuer 分配单独的存储命名空间。参见[按主机与路径分派](examples/multi_issuer.go)和[发现地址](docs/SPEC.md#121-多租户)。
- **存储基准**　运行 `scripts/bench.sh`，或用 `AUTHXLY_PG=1 scripts/bench.sh` 增加临时 PostgreSQL 同步主备。[查看 48 组吞吐和尾延迟数据](docs/STORAGE_BENCHMARKS.md)

## 验证与参考

```sh
./verify.sh --root-only
./verify.sh --workspace
GOPROXY=direct python3 scripts/check_consumer.py --released
GOPROXY=direct python3 scripts/check_consumer.py --migration
```

- [协议规格](docs/SPEC.md)说明路由、交互、存储和恢复契约。[轻量接入决策](tasks/spec-authxly-kiss.md)记录参考项目与取舍。
- [发布与验收记录](docs/RELEASE_CANDIDATE.md)列出测试证据、复跑条件、[正式版本](docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)和已知限制。
- [公开 API 快照](PUBLIC-API.txt)覆盖根包、`resource`、`providertest`、`storetest`、`storage/kv` 和 `storage/memory`。版本变更见 [CHANGELOG](CHANGELOG.md)。
