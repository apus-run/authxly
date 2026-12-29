# Authxly

通用、可组合、可替换事务存储的 Go OAuth 2.0 / OIDC / SSO 协议库（覆盖 **Provider / Client / Resource** 三角色）。根模块零外部依赖，冻结 `OAuth2Provider`、`OIDCProvider`、`Provider` 与 `Store`/`Tx` 核心契约。

## 从业务场景开始

| 需要做什么 | 只需接入 |
|---|---|
| 给业务 API 校验访问令牌 | `resource.Middleware(validator)`，按路由加 `resource.RequireScopes("orders.read")` |
| 接入上游 OIDC 登录 | `contrib/oidcclient` 的 `StartLogin` 和 `CompleteCallback`，账号绑定由宿主决定 |
| 仅给服务签发机器令牌 | `fosite.NewService`，提供机密客户端、`Store` 和 `AllowService` |
| 给浏览器应用签发令牌 | 选 `contrib/fosite` 或 `contrib/zitadel`，接入宿主会话、策略和事务存储 |
| 增加授权条件或业务声明 | `AllOf` 组合策略，`ChainClaims` 组合声明来源 |

### 仅使用机器授权

在仓库中运行 `(cd examples && GOWORK=off go test -run '^Example_service$' -v .)`，可直接验证 [client_credentials 示例](examples/service_test.go)。示例使用内存存储和临时凭据。应用中传入持久存储和从安全配置读取的客户端密钥。

```go
h, err := fosite.NewService(fosite.Config{
    Issuer: "https://id.example", Audience: "orders",
    Clients: []fosite.Client{{ID: "worker", Secret: secret, Scopes: []string{"orders.read"}}},
}, ax.Dependencies{
    Store: ax.Namespace(store, "orders-service"),
    AllowService: func(_ context.Context, s ax.ServiceIdentity) (bool, error) {
        return s.ClientID == "worker" && s.Audience == "orders" &&
            slices.Equal(s.Scopes, []string{"orders.read"}), nil
    },
})
if err != nil {
    return err
}
mux.Handle("/", h)
```

`ax` 和 `fosite` 分别来自 `github.com/apus-run/authxly` 和 `github.com/apus-run/authxly/contrib/fosite`。静态客户端密钥至少 32 字节，也可以委托 `AuthenticateClient` 验证。已有客户端目录时，组合 `LookupClient` 和 `AuthenticateClient`，或直接传入 `ledger.LookupClient` 和 `ledger.VerifyClientSecret`。无浏览器和登出路由的机密客户端可省略 `RedirectURIs`。

- 只启用 `POST /token` 的 `client_credentials`，通过 HTTP Basic 认证。无需登录、同意页、回调地址、协议密钥或签名密钥。
- 获取元数据用 `GET /.well-known/oauth-authorization-server`。配置 `ResourceAuth` 后同时启用 `/introspect` 和 `/revoke`。不注册 OIDC、授权码和登录路由。
- 返回标准 `http.Handler`，可直接用 `ax.Wrap` 包装。需要浏览器登录或混合授权时使用 `fosite.New`。

### 包装已有 Provider

已有 Provider 实例 `op` 和标准 HTTP 中间件 `limit`、`accessLog` 时，可以只给令牌端点限流，并为整个入口记录访问统计。

```go
mw := ax.EndpointMiddleware{Token: limit}
h, err := op.Decorate(mw.Decorate)
if err != nil {
    return err
}
mux.Handle("/", ax.Wrap(h, accessLog))
```

端点按方法选择，路径由引擎配置。未设置的字段沿用原方法，登录、同意、回调等路由继续由原处理器分派。多个装饰器从外到内传入。仅做全局处理时直接使用 `ax.Wrap(op, accessLog)`。使用 ZITADEL 的 Ledger 适配器时，还需在最终处理器外层调用 `storage.Browser`。日志应避开凭据、查询串和表单。

[运行示例](example_test.go)展示了相同场景下的中间件和方法覆盖。[分角色装配](examples/composition.go)展示了如何独立使用 OAuth2 与 OIDC。

## 安装与能力范围

按场景选择依赖。只保护业务 API 的服务使用根模块即可。公开子模块可直接安装，消费项目无需配置 `replace`。

```sh
# 根模块与资源保护
go get github.com/apus-run/authxly@v0.1.1

# 按需选择提供方或上游登录
go get github.com/apus-run/authxly/contrib/fosite@v0.1.1
go get github.com/apus-run/authxly/contrib/zitadel@v0.1.0
go get github.com/apus-run/authxly/contrib/oidcclient@v0.1.0
```

[正式版本表](docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)列出了各模块的独立版本和验收结果。设计取舍与后续范围见[轻量接入规格](tasks/spec-authxly-kiss.md)。

**DPoP 仅支持令牌端点的证明校验与防重放**。`RequireDPoP` 要求请求携带有效证明。签发的访问令牌仍是 Bearer，访问令牌和刷新令牌都未绑定证明密钥，资源端也不执行 DPoP 校验。因此不会在发现文档中宣告 `dpop_signing_alg_values_supported`。需要端到端发送方约束的场景不能仅依靠此开关。参见 [RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5)。

## 能力与设计

- 架构与完整规格：`docs/SPEC.md`
- 公开 API 快照：`PUBLIC-API.txt`
- 发布候选报告（A01–A26 验收证据矩阵、能力矩阵、依赖评审、部署/回退与多模块发版清单）：`docs/RELEASE_CANDIDATE.md`
- 已完成能力：
  - **P0（M1.1–M1.7.1）**：授权码 + S256 PKCE、OIDC、内省/撤销、动态客户端视图、SSO 与登出、宿主集成、可靠性内核（`ErrCommitUnknown`、`UpdateOnce`、`Checkpoint`/`Ready`、`Backfill`/`Reclaim`、租约队列 `DrainEvents`/`RetryLogouts`、`ProtectStore` AES-256-GCM 静态加密）与发布工程。
  - **P1（M2.1–M2.5）**：`client_credentials`、`refresh_token` 轮换与重用撤销族、公共客户端（RFC 8252）、`ConsentStore` 长期同意、OIDC Back-Channel Logout 1.0。
  - **P2（M3–M7 + OAuth 2.0 协议扩展）**：上游 OIDC RP（`contrib/oidcclient`）、零依赖 Resource Server 保护（`resource/`）、动态 `KeySet` 与 19 字段保留声明守卫 `ClaimsSource`（`keys.go`、`claims.go`）、动态客户端凭据解耦（`LookupClient`、`ClientAuthenticator`、加盐 HMAC-SHA256 重叠轮换）、公开零依赖契约测试套件（`providertest/`）、安全防线消融脚本（`scripts/ablation.py`，13/13 KILLED）、RFC 8628 设备流（`device.go`）、RFC 8693 令牌交换（`exchange.go`）、RFC 9126 PAR（`par.go`）、RFC 9449 证明校验（部分支持）以及 RFC 9101 JAR（`jar.go`）。

## 模块结构

| 模块 | 职责 |
|---|---|
| `.`（根模块） | `Provider` 冻结接口、路由显式分派、`Ledger` 状态机、可靠性内核、动态 `KeySet`/`ClaimsSource`、客户端凭据解耦、设备流、令牌交换、PAR、DPoP 证明校验和 JAR、`resource/`（RS 中间件与 RFC 7662 内省）、`providertest/`（公开零依赖契约测试套件）、`storage/memory`（全根模块零外部依赖） |
| `storage/db` | 基于 `gala/components/db` 的关系型 KV 存储（Postgres / MySQL / SQLite） |
| `storage/rdb` | 基于 `gala/components/rdb` 的 Redis KV 存储（Lua 原子租约事务） |
| `contrib/fosite` | OAuth2/OIDC Provider 和纯机器授权入口，详见双引擎能力矩阵 |
| `contrib/zitadel` | 基于 `zitadel/oidc/v3` 的 OP 与存储适配实现 |
| `contrib/authnly` | Authnly 会话与登出适配器 |
| `contrib/authzly` | Authzly 策略适配器 |
| `contrib/oidcclient` | 上游 OIDC 身份源 RP 适配器与 `(Issuer, Subject)` 显式账号绑定 |
| `examples` | 宿主装配、防 XSS 安全 UI 与多 issuer 同进程路由示例 |
| `internal/providercheck` | 双引擎互操作、SSO、管理、服务、双 OP 联合登录及 RFC 扩展验收套件 |
| `scripts/ablation.py` | 隔离工作区安全防线消融验证脚本 |

## 验证复跑

```sh
# 宿主机 Go 1.27.5 全量多模块验证（含零依赖门禁与 -race）
./verify.sh

# 包含 PostgreSQL 集成测试（需本机 PostgreSQL 工具链）
AUTHXLY_PG=1 ./verify.sh

# 仅验证根模块（Go 1.25+，离线可用）
./verify.sh --root-only

# 运行全量验证后，独立检查每个子模块的外部接入
python3 scripts/check_consumer.py
# 也可以只验证指定模块
python3 scripts/check_consumer.py contrib/fosite storage/rdb
# 按正式版本表逐个安装并验证。只验收 Fosite 时在末尾加 contrib/fosite
python3 scripts/check_consumer.py --released

# 运行安全防线消融验证（逐项破坏核心防线并断言回归测试必红）
python3 scripts/ablation.py

# 刷新公开 API 快照与运行核心性能基准
{
  GOWORK=off go doc -all .
  for pkg in ./resource ./providertest ./storage/memory; do
    printf '\n=== %s ===\n' "$pkg"
    GOWORK=off go doc -all "$pkg"
  done
} > PUBLIC-API.txt
GOWORK=off go test -bench=. -benchmem -run='^$' .
```
