# Authxly

通用、可组合、可替换事务存储的 Go OAuth 2.0 / OIDC / SSO 协议库（覆盖 **Provider / Client / Resource** 三角色）。根模块零外部依赖，冻结 `OAuth2Provider`、`OIDCProvider`、`Provider` 与 `Store`/`Tx` 核心契约。

## 从业务场景开始

| 需要做什么 | 只需接入 |
|---|---|
| 给业务 API 校验访问令牌 | `resource.Middleware(validator)`，按路由加 `resource.RequireScopes("orders.read")` |
| 接入上游 OIDC 登录 | `contrib/oidcclient` 的 `StartLogin` 和 `CompleteCallback`，账号绑定由宿主决定 |
| 给自己的应用签发令牌 | 选 `contrib/fosite` 或 `contrib/zitadel`，接入宿主会话、策略和事务存储 |
| 增加授权条件或业务声明 | `AllOf` 组合策略，`ChainClaims` 组合声明来源 |

已有 Provider 实例 `op` 和标准 HTTP 中间件 `limit`、`accessLog` 时，可以只给令牌端点限流，并为整个入口记录访问统计。

```go
mw := ax.EndpointMiddleware{Token: limit}
h, err := op.Decorate(mw.Decorate)
if err != nil {
    return err
}
mux.Handle("/", ax.Wrap(h, accessLog))
```

`ax` 是 `github.com/apus-run/authxly` 的导入别名。端点按方法选择，路径由引擎配置。未设置的字段沿用原方法，登录、同意、回调等路由继续由原处理器分派。多个装饰器从外到内传入。仅做全局处理时直接使用 `ax.Wrap(op, accessLog)`。使用 ZITADEL 的 Ledger 适配器时，还需在最终处理器外层调用 `storage.Browser`。日志应避开凭据、查询串和表单。

[运行示例](example_test.go)展示了相同场景下的中间件和方法覆盖。[分角色装配](examples/composition.go)展示了如何独立使用 OAuth2 与 OIDC。

## 能力与设计

- 架构与完整规格：`docs/SPEC.md`
- 公开 API 快照：`PUBLIC-API.txt`
- 发布候选报告（A01–A26 验收证据矩阵、能力矩阵、依赖评审、部署/回退与多模块发版清单）：`docs/RELEASE_CANDIDATE.md`
- 已完成能力：
  - **P0（M1.1–M1.7.1）**：授权码 + S256 PKCE、OIDC、内省/撤销、动态客户端视图、SSO 与登出、宿主集成、可靠性内核（`ErrCommitUnknown`、`UpdateOnce`、`Checkpoint`/`Ready`、`Backfill`/`Reclaim`、租约队列 `DrainEvents`/`RetryLogouts`、`ProtectStore` AES-256-GCM 静态加密）与发布工程。
  - **P1（M2.1–M2.5）**：`client_credentials`、`refresh_token` 轮换与重用撤销族、公共客户端（RFC 8252）、`ConsentStore` 长期同意、OIDC Back-Channel Logout 1.0。
  - **P2（M3–M7 + OAuth 2.0 / FAPI 协议扩展）**：上游 OIDC RP（`contrib/oidcclient`）、零依赖 Resource Server 保护（`resource/`）、动态 `KeySet` 与 19 字段保留声明守卫 `ClaimsSource`（`keys.go`、`claims.go`）、动态客户端凭据解耦（`LookupClient`、`ClientAuthenticator`、加盐 HMAC-SHA256 重叠轮换）、公开零依赖契约测试套件（`providertest/`）、安全防线消融脚本（`scripts/ablation.py`，13/13 KILLED）、RFC 8628 设备流（`device.go`）、RFC 8693 令牌交换（`exchange.go`）、RFC 9126 PAR（`par.go`）、RFC 9449 DPoP（`dpop.go`）以及 RFC 9101 JAR（`jar.go`）。

## 模块结构

| 模块 | 职责 |
|---|---|
| `.`（根模块） | `Provider` 冻结接口、路由显式分派、`Ledger` 状态机、可靠性内核、动态 `KeySet`/`ClaimsSource`、客户端凭据解耦、RFC 8628/8693/9126/9449/9101 协议扩展、`resource/`（RS 中间件与 RFC 7662 内省）、`providertest/`（公开零依赖契约测试套件）、`storage/memory`（全根模块零外部依赖） |
| `storage/db` | 基于 `gala/components/db` 的关系型 KV 存储（Postgres / MySQL / SQLite） |
| `storage/rdb` | 基于 `gala/components/rdb` 的 Redis KV 存储（Lua 原子租约事务） |
| `contrib/fosite` | 基于 `ory/fosite` 的 OAuth2/OIDC Provider 实现（含全部 P1/P2 与 RFC 扩展接入） |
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
