# Authxly 轻量接入与组合扩展规格

> 已验收 · 2026-12-29 · 根模块 `v0.1.1`，七个公开子模块各为 `v0.1.0`。本文的 P0、P1、P2 表示本轮改进优先级，与[主规格](../docs/SPEC.md)的历史里程碑分开。

**目标**　宿主按业务场景引入最少的模块。只保护 API 的服务无需启动身份提供方。只签发机器令牌的服务无需模拟用户登录。只给令牌端点限流的宿主无需重写路由。

**七个公开子模块均已通过正式版本的独立安装验收。** 版本、提交、结果及上游依赖警告见[发布记录](../docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)。完整 DPoP 令牌绑定、双引擎扩展对齐和新协议按实际业务需求另行评估。

## 1. 从四个项目取舍

| 参考实现 | 解决 Authxly 的什么问题 | 保留的做法 | 舍弃的做法及代价 |
|---|---|---|---|
| [zitadel/oidc](https://github.com/zitadel/oidc/blob/main/README.md) · [OP 存储](https://github.com/zitadel/oidc/blob/main/pkg/op/storage.go) | 资源服务只需要验证令牌，引入完整 OP 会增加依赖 | OP、RP、RS 可分别接入。可选能力按引擎列明 | 把原生 OP 存储接口放进根包会迫使每个存储后端实现签发、密钥和会话等协议操作 |
| [zitadel/zitadel](https://github.com/zitadel/zitadel/blob/main/proto/zitadel/oidc/v2/oidc_service.proto) | 登录恢复、二次认证和多标签页容易混淆会话与授权请求 | 宿主持有会话，协议层用一次性交互关联会话和授权 | 引入用户目录、MFA、组织和审批会让宿主维护两套身份状态 |
| [ory/fosite](https://github.com/ory/fosite/blob/master/compose/compose.go) | 发现文档和实际分派分别维护，容易出现声明与行为不一致 | 每个实例用同一组已启用的处理函数生成授权类型列表并分派请求 | 公开内部工厂会让调用方依赖引擎类型和装配顺序 |
| [smhanov/auth](https://github.com/smhanov/auth/blob/master/provider.go) | 简单场景需要理解过多配置 | 用可运行示例和小型函数适配器接入现有系统 | 内置账号模型和绑定规则会限制宿主选择数据库及账号合并策略 |

## 2. 业务入口与状态归属

| 场景 | 入口及必要输入 | 宿主保留的责任 |
|---|---|---|
| 保护 API（RS） | [`resource.Middleware`](../resource/middleware.go) 接收 `Validator`，按路由组合 `RequireScopes` | 选择验证器，检查具体业务对象的权限 |
| 上游 OIDC 登录（RP） | [`StartLogin` 和 `CompleteCallback`](../contrib/oidcclient/client.go)，独立浏览器绑定与存储命名空间 | 按 `(Issuer, Subject)` 显式绑定本地账号，禁止按邮箱自动合并 |
| 纯机器授权（AS） | [`fosite.NewService`](../contrib/fosite/service.go) 接收 HTTPS issuer、受众、机密客户端、`Store` 和 `AllowService` | 管理客户端凭据和授权策略，按需提供 `ResourceAuth` |
| 浏览器或混合授权（OP） | `fosite.New` 保留登录、会话、策略、同意与签名配置。已有 ZITADEL OP 可用 `contrib/zitadel` | 登录与同意页面、重新认证、精确结束会话及后台任务调度 |

根模块只依赖 Go 标准库。引擎、上游客户端和数据库驱动继续放在独立模块。两个 OP 共享基础协议契约，可选能力以[双引擎矩阵](../docs/RELEASE_CANDIDATE.md)为准。切换引擎时分离命名空间，不假设两者能互读在途交互和令牌。

### 浏览器授权的状态约束

| 转换 | 职责分工 | 可观察结果 |
|---|---|---|
| 授权请求 → 登录 → 待同意 | 宿主认证，`Ledger.CompleteLogin` 在同一事务内消费登录记录、创建待同意记录并写入事件 | 浏览器和客户端必须匹配。从原登录请求开始计时，满十分钟失效。兼容参数 `at` 不重置窗口 |
| 待同意 → 批准或拒绝 | 协议适配器校验表单和浏览器绑定，`Ledger` 复核会话撤销状态与主体、客户端版本 | 一次交互只能完成一次。已退出会话无法继续读取、批准或拒绝。静默授权仍须检查有效同意与当前授权条件 |
| 授权码 → 令牌 | 适配器完成协议校验，`Ledger` 原子提交 | 只有明确提交成功才能交付凭据。遇到 `ErrCommitUnknown` 不自动重试签发 |

机器授权直接从机密客户端认证进入 `AllowService`，无需创建用户会话、登录交互或用户同意记录。机器令牌绑定客户端、受众和范围，内省结果不返回用户 `sub`。

## 3. 优先级与完成条件

| 优先级 | 验收状态 | 验收条件 |
|---|---|---|
| P0 能力声明 | 已验证 | 只发布已接入的端点与授权类型。启用 DPoP 证明校验后，发现文档仍省略 `dpop_signing_alg_values_supported`，成功响应仍为 Bearer |
| P0 独立安装 | 7/7 正式版本通过 | 七个公开子模块使用可解析的依赖版本，无本地 `replace`。发布后从空项目逐个按真实版本安装并编译，执行机器授权示例。记录实际版本和结果 |
| P1 机器授权 | 已验证 | [最小示例](../examples/service_test.go)无需回调地址、用户会话、同意页或签名密钥。静态和动态机密客户端均能接入。缺少必要依赖时构造失败 |
| P1 包装与配置 | 端点包装已合入，持续约束 | 复用现有 `Dependencies`，不增加必填字段。只包装 Token 时，登录、同意、回调及其他协议端点继续走原路由 |
| P2 适配器维护 | 已按职责拆分 | Fosite 保持同一个包和导入路径。多种授权流程复用客户端认证和表单解析。发现文档与令牌分派共用已启用的授权类型。双引擎基础流程继续通过相同契约测试 |

### 机器授权的 HTTP 契约

- 宿主显式选择 `NewService`，返回 `http.Handler`。禁止根据空依赖把 `New` 自动降级为机器模式。自动降级会掩盖浏览器配置遗漏。
- 静态机密客户端提供至少 32 字节密钥，或交给 `AuthenticateClient` 验证。动态目录必须同时提供 `LookupClient` 和 `AuthenticateClient`。公共客户端不能使用机器授权。`Ledger.SaveClient` 允许无浏览器和登出路由的机密客户端省略回调地址。该注册不能启动授权码流程。
- `GET /.well-known/oauth-authorization-server` 只列出 `client_credentials`。不注册 OIDC 发现、JWKS、UserInfo、授权或登录页面。只有配置 `ResourceAuth` 后，才注册并公布内省和撤销端点。内省按请求上下文复核动态客户端。撤销时先认证客户端，事务内只解码存储记录并检查归属。
- `POST /token` 使用 HTTP Basic 和不超过 16 KiB 的表单正文。成功返回访问令牌、类型、有效期和范围，响应禁止缓存，不签发 ID Token 或刷新令牌。

| 失败条件 | 结果 |
|---|---|
| 未启用的授权类型 | 400 `unsupported_grant_type` |
| 查询参数、超限正文或重复授权类型 | 400 `invalid_request` |
| 客户端认证失败 | 401 `invalid_client` |
| 缺少范围、范围未注册或请求用户身份范围 | 400 `invalid_scope` |
| 机器授权策略拒绝 | 400 `access_denied` |
| 依赖故障或提交结果未知 | 503 `temporarily_unavailable`，不交付令牌 |

### 暂缓的能力

- **完整 DPoP**。当前证明验证不提供令牌发送方约束。需要该能力的宿主不能仅依赖 `RequireDPoP`。只有签发、刷新、内省、资源端验证都满足 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html#section-5)，并通过端到端互操作测试后，才重新评估发布能力声明。
- **双引擎扩展对齐**。当业务明确需要第二个引擎支持同一扩展时，先补共同契约测试。没有接入的能力在矩阵中标明，不通过空实现伪装支持。
- **其他扩展**。仅当实际接入方无法通过现有入口解决问题时，再评估纯 OAuth2 上游接入或新的参数类型。通用插件生命周期、全局注册表、账号后台和数据库抽象层均不在本轮范围。

## 4. KISS 与消融准则

1. **先选最小改动。** 整个 HTTP 入口用 `Wrap`，单个协议方法用 `EndpointMiddleware` 或嵌入 `Provider` 覆盖一个方法。授权规则用 `AllOf`，声明来源用 `ChainClaims`。包装顺序由宿主显式指定。
2. **保持接口兼容。** 冻结 `OAuth2Provider`、`OIDCProvider`、`Provider`、`Store` 和 `Tx`。两个独立实现需要相同语义且能共用契约测试时，才考虑将能力放进根包。保留已有调用方式和存储格式。
3. **做删除实验。** 在隔离副本中去掉候选抽象，比较调用方、重复逻辑和公开行为。删除后没有增加调用方负担、没有丢失契约且测试仍通过，就删掉该抽象。涉及安全或事务约束时，先补齐拒绝、回滚和并发测试，不能把测试缺失当成可删除的证据。

## 5. 验收与发布

| 公开验收入口 | 验证什么 | 无法证明什么 |
|---|---|---|
| 宿主调用构造器和真实 HTTP 路由 | `TestServiceOnly`、`TestServiceRequirements`、`TestDynamicServiceClient` 验证最小接入。`TestServiceUnknownCommit` 检查 503 和单次提交。`TestCompare`、`TestSSOM14` 验证双引擎和会话。`TestP2RFCExtensionsFositeEndToEnd` 验证声明与实际响应 | 不能证明外部项目能独立安装，也不代表通过协议认证 |
| 仓库外的空 Go 项目 | [独立消费检查](../scripts/check_consumer.py)逐个编译已打包的适配器，运行 `Example_service`。发布后再使用真实版本复验 | 本地文件代理不能证明远端标签、公共代理或版本可用性 |

从仓库根目录执行下列命令。只改文档时检查链接和契约描述即可。

```sh
./verify.sh --root-only
AUTHXLY_PG=1 ./verify.sh
python3 scripts/check_consumer.py
GOPROXY=direct python3 scripts/check_consumer.py --version v0.1.0
```

发布按根模块、存储模块、适配器的依赖顺序进行。外部安装验收按[发布说明 §5.2](../docs/RELEASE_CANDIDATE.md#52-子模块发布与验证)执行。历史设计与详细协议行为见[主规格](../docs/SPEC.md)。
