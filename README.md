# Authxly

Authxly 是可嵌入 Go 应用的 OAuth 2.0、OpenID Connect 和 SSO 协议库。宿主提供账号、会话、授权策略和页面。根模块只使用 Go 标准库，协议引擎和持久存储按需引入。

> **v0.3.0 是破坏性升级。** 请同步升级根模块和所用子模块。v0.2.0 宿主按[交互迁移表](tasks/spec-authxly-api-migration.md#第三阶段必改项)更新页面和策略。v0.1.x 宿主还须[切换存储分区并重新授权](docs/SPEC.md#62-第一阶段迁移边界)。

Fosite 和 ZITADEL 账本适配器共用 [Interactions](interaction.go) 和[同一套宿主页](examples/hostui.go)。策略先裁剪可选范围，用户再选择批准范围。记忆同意和离线授权均需显式选择。

## 安装与能力范围

在已有 Go 模块中选择需要的包。根模块要求 Go 1.25.0，子模块的最低版本见[模块清单](docs/RELEASE_CANDIDATE.md#3-模块与依赖)。

```sh
# 保护业务 API，或只使用协议核心
go get github.com/apus-run/authxly@v0.3.0

# 按需安装提供方或上游 OIDC 客户端
go get github.com/apus-run/authxly/contrib/fosite@v0.3.0
go get github.com/apus-run/authxly/contrib/zitadel@v0.3.0
go get github.com/apus-run/authxly/contrib/oidcclient@v0.3.0
```

| 业务需求 | 从这里开始 |
|---|---|
| 保护业务 API | [`resource.Middleware`](resource/middleware.go) 验证 Bearer 令牌，内层用 `RequireScopes` 检查权限范围。可接入[在线内省](resource/introspect.go)或自己的验证器 |
| 通过上游 OIDC 登录 | [`oidcclient.New`](contrib/oidcclient/client.go) 创建客户端，`StartLogin` 发起登录，`CompleteCallback` 验证回调。宿主按 `(Issuer, Subject)` [绑定账号](contrib/oidcclient/linker.go) |
| 仅给服务签发令牌 | [`fosite.NewService`](examples/service_test.go) 只启用 `client_credentials`，返回标准 `http.Handler` |
| 用户授权、SSO 或混合授权 | [`fosite.New`](examples/mount.go) 装配提供方，登录、同意和退出页面见[宿主示例](examples/hostui.go) |
| 复用已有 ZITADEL OP | [`zitadel.New`](contrib/zitadel/provider.go) 保留原生路由。接入 Authxly 授权状态时，按[装配顺序](docs/SPEC.md#22-zitadel)接入存储和浏览器绑定 |

迁移时按[旧入口替换表](tasks/spec-authxly-api-migration.md#6-旧入口替换表)更新客户端登记和存储实现。请勿混用不同次版本的模块。设备批准使用 `(*fosite.Provider).ApproveDevice`。

启用退出时，登录查询故障返回 503，原确认仍可使用。若 `EndSession` 失败，改由宿主[重试结束会话](docs/SPEC.md#9-撤权与退出)。

两个引擎的可选能力不同，选型时请查看[能力矩阵](docs/RELEASE_CANDIDATE.md#2-提供方能力矩阵)。Fosite 的 DPoP 开关只校验令牌请求的证明并防重放。访问令牌仍为 Bearer，未绑定证明密钥。

## 接入登录与同意页面

两个提供方都可以使用 `deps.UI = ax.FormUI("/interaction", render)`。宿主[渲染登录和同意页面](examples/hostui.go)，库处理浏览器绑定、表单提交和跳转。使用自己的表单协议时，按[自定义交互说明](docs/SPEC.md#42-浏览器授权)直接调用 `Interactions`。

## 运行机器授权示例

在仓库根目录执行下列命令，无需数据库或上游身份服务。

```sh
(cd examples && go test -mod=readonly -count=1 -run '^Example_service$' -v .)
```

[完整示例](examples/service_test.go)用临时凭据发起一次 HTTP Basic 请求，断言返回 `200 no-store`。实际接入时换成持久化 `Store`、自己的机密客户端和 `AllowService` 策略。无需登录页面、回调地址或签名密钥。只有配置 `ResourceAuth` 才同时提供内省和撤销。

## 包装已有提供方

以下片段假设 `op` 是 `fosite.New` 返回的实例，`ax` 是根包别名，`limit` 与 `accessLog` 是已有的 HTTP 中间件。外层记录访问统计，只有令牌端点执行限流。

```go
mw := ax.EndpointMiddleware{Token: limit}
h, err := op.Decorate(mw.Decorate)
if err != nil {
    return err
}
mux.Handle("/", ax.Wrap(h, accessLog))
```

仅处理整个入口时直接使用 `ax.Wrap`。需要覆盖单个协议方法时参见[装饰器示例](examples/decorate.go)。不要记录凭据、查询串或表单。

## 验证与参考

```sh
./verify.sh --root-only
./verify.sh --workspace
```

- [协议规格](docs/SPEC.md)说明路由、交互、存储和恢复契约。[轻量接入决策](tasks/spec-authxly-kiss.md)记录参考项目与取舍。
- [发布与验收记录](docs/RELEASE_CANDIDATE.md)列出测试证据、复跑条件、[正式版本](docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)和已知限制。
- [公开 API 快照](PUBLIC-API.txt)覆盖根包、`resource`、`providertest`、`storetest` 和 `storage/memory`。版本变更见 [CHANGELOG](CHANGELOG.md)。
