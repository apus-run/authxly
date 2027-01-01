# Authxly 协议与宿主契约

本文说明当前实现的输入、状态变化和失败语义。[README](../README.md)提供安装与示例，[轻量接入决策](../tasks/spec-authxly-kiss.md)记录取舍，[发布记录](RELEASE_CANDIDATE.md)维护版本、引擎差异和测试证据。公开签名以 [Go 源码](../provider.go) 和[根模块 API 快照](../PUBLIC-API.txt)为准。

> **v1.0.0 正式版**　公开领域类型由 [model](../model) 定义。[store](../store) 的三个事务入口保持不变。接口替换和停写步骤见[迁移指南](../tasks/spec-authxly-api-migration.md#v0100-升级与回退)。

候选版的冻结范围、宿主兼容要求和验证方法见[公开接口冻结](API_FREEZE.md)。

## 1. 角色与扩展

授权服务器（AS）签发令牌，OpenID 提供方（OP）还提供身份声明。上游登录客户端（RP）和资源服务（RS）可独立使用。宿主负责账号、会话、登录页面、授权策略、对象级权限和后台任务。根模块只依赖 Go 标准库。

| 调用方的需求 | 使用的接口 | 约束 |
|---|---|---|
| 挂载协议入口 | `http.Handler`、`Wrap` | 保留引擎完整路由。中间件按从外到内的顺序传入 |
| 包装特定端点 | [EndpointMiddleware](../endpoint.go) | 构造时按端点名调用一次，第一个中间件位于最外层。返回空处理器、重复路径或非法路径导致构造失败 |
| 管理授权和会话 | [NewAdmin](../admin.go) | 传入固定 issuer 和已隔离的 Store。客户端、主体、授权、刷新族和会话使用各自的 ID 类型 |
| 执行后台任务 | [Authority.Worker](../authority.go) | 调用 RunOnce 或 Run。未提供回调的队列保留原任务 |
| 替换存储 | [Store、Reader 和 Tx](../store.go) | 见 §6，使用领域事务或 KV 适配器 |

`fosite.New`、`fosite.NewService` 和 `zitadel.New` 在最后接收可变数量的端点中间件，返回 `(http.Handler, error)`。端点名与 URL 独立，支持 ZITADEL 自定义路径。登录与同意页共用 `EndpointInteraction`，由请求方法区分展示和提交。见[端点对照测试](../internal/providercheck/assembly_test.go)。

## 公开契约与错误

- `model.ClientID`、`SubjectID`、`SessionRef`、`InteractionID`、`GrantID` 和 `FamilyID` 是不同类型。`Identity.ReauthenticatedFor` 使用 InteractionID。`Browser.GrantIssued` 给出的 GrantID 可以直接传给 `Admin.RevokeGrant`。与 JSON、HTTP 和外部目录交换数据时再转为文本。
- `db.New`、`rdb.New` 和 `kv.New` 返回存储和错误。`memory.New()` 没有必需配置。无效构造参数、注册数据、检查点及投递参数匹配 `ErrInvalid`。同名密钥或登记冲突分别使用 `ErrDuplicate`、`ErrConflict`。已绑定外部目录时，本地登记操作返回 `ErrExternalRegistry`。
- 授权拒绝用 `IsDenied`。未知提交优先于拒绝，不能自动重放。上下文和外部服务错误保留原始原因。
- 根包保留面向宿主的简写，队列、底层读写端口由 `store` 定义，生命周期记录由 `model` 定义。官方适配器通过 [protocol.Engine](../internal/protocol/engine.go) 调用协议操作。应用不引用内部包。

## 2. 提供方装配

### 2.1 Fosite

用 `ax.New(ax.Config{...})` 为固定 HTTPS issuer、受众和隔离分区创建一次 Authority。`Status` 和 `Policy` 必填。省略 `Clients` 时使用本地目录，显式设置后以该目录为准。构造时复制配置选项，`Config()` 返回独立副本。客户端目录、密钥集、存储和回调是并发共享的服务。Authority 不拥有连接池，也不会自行启动 Worker。

| 入口 | 必需输入 | 可选项 |
|---|---|---|
| [fosite.New](../contrib/fosite/provider.go) | Authority 的 `Keys` 和 `fosite.Config` 中至少 32 字节的 Secret、Browser.Login、Browser.UI | 交互页面和退出使用 Browser。`ax.Config.Tokens` 启用刷新和资源端点，`fosite.Config` 选择 Device、Exchange、PAR、JAR、DPoP |
| [fosite.NewService](../contrib/fosite/service.go) | `ServiceConfig` 的 Issuer、Audience、Store 与 Allow | 仅机器授权。Clients 为空使用本地目录，另可设置 ResourceAuth 和 DPoP |

两个入口的装配示例见[机器授权](../examples/service_test.go)和[浏览器授权](../examples/mount.go)。配置退出页面须同时提供 EndSession。自定义 ConsentTTL 需提供 Consents。

### 2.2 ZITADEL

[`zitadel.New`](../contrib/zitadel/provider.go) 保留原生 OP 的端点配置。使用其他原生存储时，仍传入宿主的 `/login/` 处理器。使用 [Authxly 存储](../contrib/zitadel/storage.go) 时按以下顺序装配。

1. 准备原生 `op.Storage`，需要扩充验证密钥时使用 `WithVerificationKeys` 或 `WithKeySet`。
2. 调用 `zitadel.NewStorage(base, authority, browser)`。只接受授权码模式，拒绝 AllowService 和 Refresh。原生 OP 的 issuer 要与 Authority 一致，HTTP 入口拒绝不匹配的 issuer。签名选择见 §7。
3. 将存储传给原生 OP，配置授权码、S256 和不透明访问令牌。调用 `zitadel.New(p, nil)`，按需传入端点中间件。适配器在授权和回调端点内部绑定浏览器请求，按原生端点生成回调。见[双引擎装配测试](../internal/providercheck/compare_test.go)。

**发现文档**　使用 `*zitadel.Storage` 时，仅声明 `authorization_code`、`code` 和 `client_secret_basic`，保留已配置的 S256 与自定义路径。过滤 `offline_access`，保留其他已配置的 scope。移除设备授权地址、请求对象、客户端签名算法和后通道退出声明。内省与撤销仍由 `ResourceAuth` 控制，浏览器退出由 `EndSession` 控制。使用其他原生存储时不改写 OP 的发现文档。

此模式要求 `openid`、`nonce`，拒绝 `offline_access`。确认标记和批准授权码分两步写入，标记本身不能换码。原生 OP 的后续签名和 HTTP 输出不在账本事务内。若直接传入其他原生存储，不能假设 Authxly 会接管内省、撤销、退出及其发现字段。

## 3. 客户端、会话与策略

### 3.1 每个实例选择一个客户端目录

[`ClientRegistry`](../model/registry.go) 包含 `Client(ctx, ClientID) (Client, error)` 和 `VerifySecret(ctx, ClientID, string) error`。查询只返回登记信息的独立副本，不含密钥。客户端不存在时返回 `ErrNotFound`，凭据不匹配返回 `ErrDenied`，依赖故障保留错误。未找到、停用或查询故障都不会触发目录回退。返回的 ID 与查询不符，或启用的登记缺少版本、字段无效时，按目录故障处理。明确未登记请返回 `ErrNotFound`。

| 来源 | 接入方式 |
|---|---|
| 静态 | `NewStaticClients` 接收 `StaticClient{Client, Secret}`。将结果赋给 `Config.Clients` 或 `ServiceConfig.Clients`。机密客户端密钥至少 32 字节，公共客户端不得提供密钥。见[机器授权示例](../examples/service_test.go) |
| 账本 | 省略 Clients时使用协议 Store 内的本地目录，用 `SaveClient` 管理登记，用 `SaveClientSecrets` 替换哈希凭据。新建时版本为空，更新时提交读到的版本，冲突返回 `ErrConflict`。每次成功保存都产生新版本 |
| 宿主 | 实现两方法接口，替换旧的 `LookupClient` 与 `AuthenticateClient` 回调。元数据、登录、令牌、退出与通知共用此实例。已选中的目录故障时不回退到本地目录 |

登记须显式设置 `Enabled`、`GrantTypes`、`Scopes`、`Audiences`。静态和宿主目录必须提供非空且不复用的 `Revision`，授权相关配置变化时更换。公共客户端设置 `Public`，其余客户端使用 Basic。授权码必须有已登记回调地址，公共客户端的 IP 回环与私有 URI 匹配规则见 [MatchRedirectURI](../model/client.go)。

**存储包装与同库判定**　v0.6.1 比较目录和协议 Store 时，仅剥离内置 `Observer.Store`，支持单侧包装和嵌套包装。`kv.Namespace` 和 `kv.Protect` 保留隔离边界。自定义包装必须向 provider 和 Admin 传入同一实例。

显式注册表与协议存储共用实例时，按本地路径在同一快照核对登记版本与权限。旧版单侧观测产生的 External 标记不会改变这个判定。访问令牌、刷新凭据、机器令牌和记住的同意均需通过当前登记检查。外部目录仍在事务外查询，漏配外部目录的凭据继续被拒绝。

**配置版本与安全纪元**　Revision 用于保存时的乐观并发和进行中请求的版本核对。已激活授权及机器令牌绑定 SecurityEpoch，并在使用时复核当前客户端、授权类型、受众、获批范围、回调地址和刷新资格。账本管理本地纪元，调用方不能通过 SaveClient 指定或恢复旧纪元。外部目录未提供纪元时以 Revision 代替。旧凭据未记录纪元时按签发时的 ClientRevision 比对。

| 变更 | 对既有授权的影响 |
|---|---|
| 增加受众、回调地址或范围 | 保留，不扩大此前批准的权限 |
| 收窄登记 | 不符合当前登记的授权暂停使用。在同一纪元内恢复权限后，仍有效且未被撤销的授权可以继续使用 |
| 停用或改变 Public | 更换纪元，重新启用或恢复类型不能恢复旧授权 |
| `Admin.RevokeClientGrants` | 一次事务更新本地纪元与配置版本，按事件设置写入 client.grants_revoked，无需分页扫描。客户端仍可按当前配置申请新授权 |

### 3.2 授权类型白名单

实例启用能力后，仍须通过客户端白名单、受众、范围和宿主策略检查。空白名单、重复项、未知类型和不兼容的认证方式拒绝登记。发现文档描述实例能力，不保证每个客户端都能使用。

| 白名单项 | 生效条件 |
|---|---|
| `authorization_code` | 授权入口、登录恢复、PAR、同意和换码使用同一客户端版本。仍要求 PKCE S256 |
| `refresh_token` | 同时登记授权码并启用 `Refresh`。任一条件不满足时，换码不附赠刷新令牌，授权入口拒绝 `offline_access` |
| `client_credentials` | 机密客户端且启用 `AllowService`。可省略浏览器回调 |
| `GrantTypeDeviceCode` | 启用 `Device`，发起和轮询均校验。批准时绑定用户和会话 |
| `GrantTypeTokenExchange` | 机密客户端且启用 `Exchange.Allow`。目标受众和授予范围都必须已登记 |

未启用的令牌授权类型返回 `unsupported_grant_type`。已启用但不在已认证客户端白名单内的机器授权、设备授权、刷新或交换返回 `unauthorized_client`。不可信的授权回调仍在本地拒绝。未完成交互和记忆同意仍绑定登记版本，已激活授权按安全纪元复核。

在认证或策略检查后直接调用账本时，将已核对的版本填入 `Access.ClientRevision`、`ServiceIssue.ClientRevision` 或 `ExchangeIssue.ClientRevision`。填写后，若签发时读到的版本不同，账本拒绝签发。留空时以账本绑定时读取的版本为准。外部目录在事务外读取，要求跨库严格同步的宿主须协调目录更新和本地签发。

### 3.3 宿主会话与策略

- **宿主会话**　`Login.Current` 用 `ErrDenied` 或 `http.ErrNoCookie` 表示未登录，其他错误按依赖故障处理。`Identity` 提供稳定的 `Subject`、精确的 `SessionRef` 和实际 `AuthTime`。强制重新认证还要设置 `ReauthenticatedFor` 为本次交互 ID。可用 [Authnly 适配器](../contrib/authnly/adapter.go)或自有实现。Authnly 适配器的 `Active` 和 `EndSession` 需要 `Refs`，多实例须能解析同一会话引用。
- **认证事实**　只通过可信会话的 `Identity.ACR` 和 `Identity.AMR` 提供认证上下文与认证方法。两端将事实写入 ID Token。Authnly 的 `SessionMetadata` 可保存这两项。普通扩展声明不能写入保留字段。未实现按 `acr_values` 发起认证升级。
- **范围决策**　`Policy.Decide(ctx, Access)` 返回 `Decision{Scopes, Reason}`。布尔函数用 `PolicyFunc` 适配，允许时保留请求范围，拒绝时返回空范围。需要裁剪时用 `DecisionFunc` 或 [Authzly](../contrib/authzly/adapter.go)。`Reason` 只供宿主诊断。错误原样向内传播。
- **校验**　`Decide` 拒绝空、重复、非法或超出请求的结果。`AllOf` 让各策略独立评估原请求并取交集，空集合或空交集拒绝。`Check` 要求所有范围获准。协议核心 先检查会话，再调用完整范围校验。既有授权和令牌在使用时不能静默降权，权限不足则拒绝。机器身份继续走 `AllowService`。

**rc.2 配置错误**　Authnly 缺少 Manager 时，登录、当前会话、活跃查询和结束会话返回 `ErrInvalid`。`Active` 和 `EndSession` 还要求有效的 `Refs`。索引中找不到会话仍表示不活跃。登录时未提供索引可沿用原有行为，传入持有空指针的索引则在创建会话前失败。

## 4. HTTP 与交互

### 4.1 Fosite 路由

下表列出相对挂载路径。客户端应读取实际发现文档。ZITADEL 的路径由原生 OP 决定。

| 方法与路径 | 启用条件或用途 |
|---|---|
| `GET /.well-known/openid-configuration`、`GET /jwks`、`GET /userinfo` | `New`。UserInfo 需要有效的 OIDC 访问令牌 |
| `GET /.well-known/oauth-authorization-server` | `NewService`，只列出 `client_credentials`，不公布浏览器端点 |
| `GET /authorize`、宿主指定路径的 GET 和 POST | `New` 发起授权，宿主通过 §4.2 的交互接口完成登录与同意 |
| `POST /token` | 两种模式共用。发现文档和分派使用[同一组授权处理函数](../contrib/fosite/token.go) |
| `POST /introspect`、`POST /revoke` | 配置 `ResourceAuth` 后同时启用 |
| `GET /logout`、`POST /logout` | `New` 配置 `EndSession` 后启用 |
| `POST /device/authorize`、`POST /par` | `New` 分别配置 `Device`、`PAR` 后启用 |

### 4.2 浏览器授权

[Fosite 授权端点](../contrib/fosite/interaction.go)限制原始查询串为 8 KiB。常规请求要求 `response_type=code`、客户端 ID、回调、范围、`state` 和 PKCE S256。OIDC 必须有 `nonce`。纯 OAuth 不接受 `nonce`、`profile` 或 `email`。重复参数或未登记的回调在本地拒绝。ZITADEL 入口见 §2.2。

**独立交互**　可信宿主从 `authority.Interactions()` 获取四个操作。提供方和交互服务使用同一个 Authority。宿主通过 `Browser.UI` 挂载页面入口，在自己的后端处理交互。宿主须保护自己的表单和会话，不要将可信服务直接暴露给前端。

| 操作 | 输入与结果 |
|---|---|
| `Get(ctx, id)` | 返回纯协议 `Prompt`，包含步骤、客户端、所选受众、主体、可选范围和认证约束 |
| `Login(ctx, id, who)` | 核对身份、认证时间和会话。强制认证须提供本次交互的 `ReauthenticatedFor`，认证时间不得早于请求所在秒 |
| `Approve(ctx, id, who, decision)` | 接受有效非空子集，复核身份、会话和授权策略 |
| `Deny(ctx, id, who)` | 拒绝当前同意请求，恢复后返回协议拒绝结果 |

后三项在同一事务中更换交互标识并保留到期时间。将 `Completion.ResumeURL` 仅交还做出决定的浏览器。`GET /interaction/resume`（`EndpointResume`）在 issuer 路径下校验原始 cookie、一次性 verifier、当前身份和会话。登录恢复时必须保留相同的 `AuthTime`。缺少凭据或重复恢复均失败。恢复句柄只保存摘要，下一步落库时原子消费。ZITADEL 原生回调使用独立 verifier，读取请求时只核验，写入授权码时消费。禁止记录恢复地址及查询串。

`errors.Is(err, ax.ErrDenied)` 仍可判断拒绝。用 `errors.As` 读取可选的 `*ax.Denial` 原因，仅供内部诊断。优先判断 `ErrCommitUnknown`，或使用 `ax.IsDenied` 排除未知提交。

**表单适配**　两端共用 [FormInteractions](../interaction.go)。装配时调用一次 `Browser.UI`，宿主返回一个站内绝对路径及其 HTTP 处理器。路径须规范且不能覆盖协议端点。需要交互时浏览器转到该路径，只携带不透明 `id`。示例见 [InteractionUI](../examples/hostui.go)。

| 方法 | 宿主调用与状态变化 |
|---|---|
| `Get` | GET 仅读取。返回登录、重新认证或同意提示。刷新页面不消费交互。同意页只展示登记和策略允许的范围，之后策略放宽也不会扩大这次可选范围 |
| `Resume` | 登录成功后同源 POST。读取可信会话。`prompt=login` 或 `max_age=0` 要求本次交互的 `ReauthenticatedFor`。成功后消费登录记录，进入同意页时更换 ID 和 CSRF，沿用原始期限 |
| `Approve` | 同源 POST，`GrantDecision.Scopes` 必须是展示范围的非空无重复子集。OIDC 保留 `openid`。离线访问必须同时选择 `offline_access`、单独确认 `Offline`、启用刷新并得到客户端许可。可以放弃离线范围继续在线授权 |
| `Deny` | 同源 POST 拒绝待确认授权，向已验证回调返回 `access_denied` 和原 `state`。确认与拒绝互斥 |

**标准表单**　用 `ax.FormUI("/interaction", render)` 装配。渲染函数接收 `http.ResponseWriter`、`*http.Request` 和 `ax.FormPrompt`。将提示中的 `id`、`csrf` 放入隐藏字段，同源 POST 提交唯一的 `decision`，取值为 `resume`、`approve` 或 `deny`。批准时每个选中范围提交一个 `scope`。离线访问只能通过 `offline=yes` 单独选择，库自动补入 `offline_access`。勾选 `remember=yes` 表示记忆同意，未勾选时省略该字段。处理器负责绑定、分派、错误映射和跳转。

**自定义交互**　宿主在读取请求表单前调用 `b, err := ax.Bind(r)`。绑定对象携带原始请求上下文和已解析的交互 ID，无需从表单再次取值。调用 `ui.Get(b)`、`ui.Resume(b)`、`ui.Approve(b, decision)` 或 `ui.Deny(b)`。POST 只接受不带查询串的 URL 编码表单，上限 16 KiB，必须有唯一的 `id` 和 `csrf`。库核对方法、Origin、浏览器绑定 Cookie、交互 ID、有效期、主体、会话与登记版本。Cookie `__Host-ax_bind` 使用 Secure、HttpOnly 和 SameSite=Lax。页面自行定义选择控件，不能从表单读取身份、回调或受众。成功后调用 `Redirect.ServeHTTP(w,r)`。Fosite 直达 RP，ZITADEL 先经原生回调。零值绑定和跳转均无效。明确拒绝可用 `IsDenied` 判断，依赖故障或提交结果未知返回 503，不泄露底层错误。

**记忆同意**　两端仅在启用 `Consents` 且用户明确选择 `Remember` 时，签发成功后将实际批准范围合入未过期的历史记录。读取失败不覆盖原记录。静默授权须匹配主体、客户端、登记版本、受众和当前允许的全部范围。原生公共客户端和请求离线访问时要求交互。`prompt=consent` 强制确认，`prompt=none` 不展示页面，缺少登录或同意分别返回 `login_required` 或 `consent_required`。

**授权上限**　协议核心在消费待确认记录的事务内复核范围并保存实际选择。RP 核对原 `state`，凭原回调和 `code_verifier` 换码。响应、授权通知、内省、声明和刷新族上限均以实际批准范围为准。同意前登记版本发生变化需要重新申请。有效期内重用已兑换的授权码会触发撤权。

### 4.3 上游登录与资源访问

[`oidcclient.New`](../contrib/oidcclient/client.go) 接收固定 HTTPS issuer、客户端、HTTPS 回调地址及独立存储。`StartLogin` 写入绑定 `__Host-ax_up_bind` 的一次性状态，使用 PKCE S256 和 nonce。`CompleteCallback` 消费状态后再换码，失败时重新发起登录。成功回调携带非空 `iss` 时校验它，`RequireIssuerParam` 可要求必须提供。客户端验证 ID Token 的签名、issuer、受众、有效期、nonce，并按登录请求校验认证时间。启用 `FetchUserInfo` 后，UserInfo 的 `sub` 必须等于 ID Token 的 `sub`。账号绑定见 §12.3。

[`resource.Middleware`](../resource/middleware.go) 只从单个 Authorization 请求头读取 Bearer 令牌。验证成功后写入 `Principal`，内层使用 `RequireScopes`。缺失或无效令牌返回 401，范围不足返回 403，验证器不可用返回 503。机器主体可没有 `Subject`。

[`NewIntrospector`](../resource/introspect.go) 要求 HTTPS 内省地址、凭据和目标受众，不跟随重定向，响应上限 64 KiB。要求 `active`、匹配的 `aud` 和有效的 `exp`，检查可选 `nbf`。数组受众必须包含目标值。配置 `Issuer` 后校验 `iss`。非空的 `token_type` 必须是 Bearer。业务对象权限由资源服务另行判断。

从 rc.2 起，资源中间件将持有空指针或空函数的验证器按未配置处理。有 Bearer 凭据时返回 503。`ClockSkew` 保留亚秒精度，最早在 `nbf - ClockSkew` 生效，到 `exp + ClockSkew` 即失效。返回的到期时间仍为原始 `exp`。

`oidcclient.New` 和 `StoreLinker` 拒绝持有空指针的 Store。`CallbackHandler` 未配置 `onSuccess` 时不会消费 state 或兑换授权码。有 `onError` 时向它报告 `ErrInvalidConfig`，否则返回 500。两种路径均设置禁止缓存响应头。

## 5. 令牌与可选能力

### v1.2.0 Fosite 资源选择

`authxly.Config.Resources` 和 `fosite.ServiceConfig.Resources` 在必填的 `Audience` 之外增加可选目标。构造时验证并复制配置，`Authority.Config()` 返回独立副本。额外目标和显式 `resource` 均须为无片段的绝对 URI。原始方括号仅用作主机 IP 字面量的界符，路径与查询中的方括号须百分号编码。按原字符串精确比较，尾斜线、大小写和转义写法不同的值不合并。沿用非 URI 默认值的宿主可以继续省略参数。ZITADEL 仍使用默认受众。

| 入口 | 目标的来源 |
|---|---|
| 授权、PAR 推送、设备授权、两种客户端凭证入口 | 接受一个 `resource`，省略时取默认值。所选目标必须同时获实例、`Client.Audiences`、授权类型、范围和宿主策略许可。客户端可以只登记额外目标 |
| JAR 与 PAR 引用 | 只接受已验签对象内的单个字符串或已保存的请求。外层不能增加或替换目标。请求对象的 `aud` 仍校验 issuer |
| 换码、刷新、设备轮询 | 从原授权继承受众并复核当前许可。显式值必须与绑定值相同 |
| Token Exchange | 沿用 §5.2 的独立目标与策略检查 |

合法请求中目标为空、重复、格式非法、未经许可或与绑定不符时，返回 HTTP 400 `invalid_target`，不产生新凭据。未验证的回调地址不会收到重定向。客户端认证、无效凭据、范围及外层封装错误保留原处理方式。

登录和同意页通过 `Prompt.Audience` 或嵌入该字段的 `FormPrompt` 展示受众。浏览器证明绑定 issuer、选定受众与浏览器 cookie，恢复时从服务端状态读取受众。记忆同意按受众隔离。授权、令牌、策略和声明解析使用同一个目标。ID Token 的 `aud` 仍为客户端。内省只向匹配的资源服务返回活跃状态。UserInfo 仅接受默认受众且带 `openid` 的有效令牌。

### 5.1 机器授权

[`client_credentials`](../contrib/fosite/service.go) 请求带 `grant_type` 和非空 `scope`，v1.2.0 起可选一个 `resource`，使用机密客户端 Basic 凭据。范围必须已注册且不重复，拒绝 `openid`、`profile`、`email`。策略收到客户端、受众、范围。成功响应包含 `access_token`、`token_type=Bearer`、`expires_in` 和 `scope`，不签发 ID Token 或刷新令牌。内省返回 `client_id`，不返回用户 `sub`。错误见 §8。

### 5.2 Fosite 可选能力

| 依赖 | 运行约束 |
|---|---|
| [`Refresh`](../internal/ledger/refresh.go) | 授权码兑换时，客户端获准刷新才创建刷新族。刷新请求的 `scope` 只能取原授权的非空子集，省略时沿用原范围。收窄仅影响本次访问令牌，不改变刷新族和已签发令牌的范围。轮换不延长族的原始期限。若同一客户端重用已轮换但尚未到期的凭据，账本撤销整族并记录一次重用事件。过期凭据即使尚未清理，也不能影响后继凭据。只有离线授权且显式配置 `OfflineSurvivesLogout` 才允许跨中央退出存续，仍需复核策略和版本 |
| [`Device`](../contrib/fosite/device.go) | 用 `fosite.NewDevices(authority, cfg)` 装配。`Lookup(ctx, code)` 返回请求和 RequestID。批准时传 `fosite.DeviceDecision{UserCode: code, RequestID: offer.RequestID, Identity: who, Scopes: selected}`，拒绝时调用 `Deny(ctx, code, offer.RequestID)`。两者均返回 error。展示与提交都先运行可选的 `DeviceConfig.AllowLookup(ctx)`。签发及内省仅保留批准范围 |
| [`Exchange`](../contrib/fosite/exchange.go) | 仅机密客户端。以访问令牌作为输入，由 `Exchange.Allow` 审批。使用 actor 还需 `AllowDelegation` |
| [`PAR`](../contrib/fosite/par.go) | `request_uri` 绑定推送客户端并一次性消费。`RequirePAR` 要求授权入口使用已推送请求 |
| [`JAR`](../jar.go) | 必须提供 `ClientKeys`。校验签名、客户端、受众和有效期，不允许嵌套请求。与强制 PAR 组合时在推送端点提交签名请求 |
| [`DPoP`](../internal/ledger/dpop.go) | `RequireDPoP` 要求提交证明。入口只检查头部数量及必填条件。机密客户端认证成功后才消费证明。公共客户端须先通过授权码与 PKCE 校验，或通过刷新凭据、设备码的归属检查。访问和刷新令牌未绑定证明密钥，资源端不验此证明，发现文档省略 `dpop_signing_alg_values_supported` |

**rc.2 签名请求**　参照 [RFC 9126 §3](https://www.rfc-editor.org/rfc/rfc9126.html#section-3)，`/par` 携带 JAR 时授权参数放入签名对象。表单仅接收单个 `request` 和按现有认证规则检查的 `client_id`。Basic 客户端可以省略该字段，提供时须与身份一致。多余字段返回 400 `invalid_request`。`max_age` 可以是非负 JSON 整数或十进制数字字符串，沿用交互端点上限 2³² 秒。显式空串、空值、负数、小数和溢出值均无效。

RSA 公钥要求正模数且至少 2,048 位，指数须为 3 至 2³¹−1 的奇数。DPoP 嵌入公钥在转换为平台整数之前检查范围。ZITADEL 原生验证密钥仍保留其自身的标识规则。

设备轮询使用 [`PollDeviceChecked`](../internal/ledger/device.go)。批准记录必须与设备请求的客户端、主体、受众和范围一致。会话与策略在写事务外检查，提交时重新核对批准记录、有效期、版本和会话阻断状态。记录无法解析或检查未通过时不签发令牌。宿主无需构造 Fosite 的内部 JSON。

令牌交换只支持一个目标。省略 `audience` 和 `resource` 时使用提供方默认受众。显式值不能为空，两者同时提供时须一致。策略返回的受众必须等于目标，请求客户端须在所选目录登记该受众。授予范围须同时属于源访问令牌的实际范围和请求客户端的登记范围。指定 `scope` 时不得为空或重复，结果还须是本次请求范围的子集。

**换发链**　[ExchangeConfig](../internal/ledger/exchange.go) 的 MaxChainDepth 默认为 3，允许配置 1 至 32。ChainDepth 表示拟签发的层数，首次为 1。超过上限时端点返回 invalid_grant。策略可以读取 SourceExpiresAt 和 ChainDepth。发布事务复核来源、可选 actor 及各自的父链。外部目录在事务外查询，跨库无法保证同一提交点。

实际到期时间取签发时刻加策略 TTL 与来源到期时间的较早者。expires_in 使用已提交的有效时长，向下取整到秒。每个子授权仅保存直接来源的令牌摘要、授权、刷新族、深度和本次委托身份。读取时在同一快照逐层复核。撤销来源令牌、授权、刷新族或客户端会使依赖它的后代不可用，刷新重用触发的整族撤销同样生效。父链缺失或不一致时不交付后代权限。无需批量改写所有子记录。

启用 AllowDelegation 后，委托凭据必须是已核对的用户访问令牌。内省的 act 含 sub、client_id，历史身份嵌套在 act.act。没有委托历史时省略 act。actor 仅在签发时复查，后续吊销 actor 不单独触发级联，历史身份只供审计。

### 5.3 内省与撤销

[内省与撤销](../internal/tokenhttp/service.go)接收表单正文中的 `token`，可附 `token_type_hint`。内省由 `ResourceAuth` 认证资源服务并返回其受众。两个引擎的内省均使用请求上下文复核客户端登记和策略。目录查询故障时，内省与撤销均返回 503。未知、无效或受众不符时只返回 `{"active":false}`。撤销验证令牌所属客户端。未知、已撤销或不属于调用方的令牌按幂等成功处理。撤销访问令牌只删除该令牌，撤销有效刷新凭据会使所属族失效。

**短时回拨**　v0.10.2 起，用户访问令牌和刷新令牌的只读查询以授权激活时间和令牌签发时间中较晚者作为生效下界。若本机时钟落后该下界不超过 100 毫秒，先结束读事务，按差值等待一次，再用新快照和当前时钟复核授权、凭据与绑定。访问令牌还会重新检查整条委托链。时间仍不足或偏差超过上限时返回不活跃。等待服从请求取消和截止时间。没有延长有效期，也不会因时钟偏差重放写操作或重试存储错误。此规则不适用于机器令牌。

已消费的刷新令牌只能用于识别重用。即使回拨至签发或激活之前，仍须校验原授权、撤销状态、期限、客户端归属和绑定。所有者重用触发撤族，其他客户端不能触发撤族。参见[回拨与重用回归](../clock_step_test.go)。

内省、UserInfo 和令牌交换读取该枚访问令牌的实际范围。[`RotateRefresh`](../internal/ledger/refresh.go) 接收 `Rotation`，由核心校验刷新族所有者和范围子集。`Scopes=nil` 沿用原授权，显式空列表、重复或越界范围均拒绝且不消费原凭据。刷新时移除 `openid` 后不能使用 UserInfo，移除 `profile` 后不返回姓名。浏览器授权继续核对回调地址。设备和交换令牌由明确的授权类型标识，内省按实际目标受众隔离，撤销按客户端归属判断。

### 5.4 默认时间窗口

| 对象 | 默认值或固定值 |
|---|---|
| 登录、待同意、退出确认 | 10 分钟。登录转同意不重置计时 |
| 授权码 | 批准后 1 分钟 |
| 账本授权码兑换与刷新后的访问令牌 | 最长 599 秒，不超过授权到期时间。客户端以实际响应和在线验证为准 |
| 换发令牌 | 策略未指定时默认 599 秒，始终受来源到期时间约束 |
| 机器访问令牌 | 600 秒 |
| 在线、离线刷新族 | 分别默认 24 小时、30 天 |
| 记住的同意、上游 RP 状态 | 分别默认 30 天、10 分钟 |
| PAR、设备授权 | PAR 默认 60 秒，最长 10 分钟。设备授权默认 10 分钟，初始轮询间隔 5 秒 |

账本在到达有效期时即排除过期记录，物理清理由宿主另行调度。协议验证器允许的时钟偏差按各自配置处理。

## 6. 事务与存储

[Store](../store.go) 定义三项操作。后端负责开启事务、释放资源、提交和回滚，允许多个调用方并发使用同一实例。

| 调用 | 契约 |
|---|---|
| `View(ctx, fn)` | 成功开启快照后调用一次。所有读取属于同一逻辑快照。快照失效时返回错误，调用方丢弃读取结果 |
| `Update(ctx, fn)` | 可串行化，写后可读。并发创建同一记录只有一个成功者。回调报错、发生 panic 或提交前检测到取消时回滚，panic 清理后继续传播 |
| `DeleteExpired(ctx, before, limit)` | 全局单批预算 1 至 1000。截止时间含边界，返回实际删除的记录数。一次最多选择 limit 个到期键，删除记录与二级索引一起提交。应周期性调度 |

`Reader` 通过 Grant、GrantByFamily、Token、Interaction 和 Grants 返回独立的领域值。未命中返回 ErrNotFound，列表返回空页。`Tx` 继承读取能力。凭据创建、一次性消费、授权激活和撤销分别调用具名操作。回调退出后不得保留事务或读取器，不跨协程共享。

```go
err := store.View(ctx, func(r ax.Reader) error {
    grant, err := r.Grant(ctx, id)
    if err != nil {
        return err
    }
    page, err = r.Grants(ctx, ax.GrantQuery{Subject: grant.Subject, ClientID: grant.ClientID})
    return err
})
```

客户端目录、会话阻断、回执和扩展状态通过 `Reader.State()` 和 `Tx.StateTx()` 参与同一事务。Get 和 Set 复制字节，Delete 幂等。Expire 对缺失键无操作，可重复指定期限，更新值保留期限，删除会清除期限。自定义后端的 `Tx.AppendEvent` 可直接调用 `ax.AppendEvent(ctx, tx, event)` 复用 Worker 的队列格式。

授权标识和文本字段使用有效的 UTF-8，协议快照和辅助值可以是任意字节。内置 KV 只在单次写入尝试内复用最近的授权和凭据，读取时复制切片，提交、回滚或重试时丢弃副本。

可直接实现领域存储，也可实现 [kv.Backend](../storage/kv/kv.go)，交给 `kv.New` 管理编码、授权归属索引、刷新族与队列状态转换。使用 `storetest.Run(t, func() ax.Store { return memory.New() })` 的形式为每个子测试提供全新的隔离实例。[契约套件](../storetest/suite.go) 直接调用待测后端。

**换发排队**　v1.2.1 候选版在进入 KV 写事务前，按存储实例、有效命名空间和主体排队。每组同时放行 1 个请求，按到达顺序最多等待 128 个请求，最长等待 1 秒。队满或内部等待超时且上下文仍有效时，直接走原事务路径。因此实际并发可能超过 1。上下文取消或截止时停止等待，不启动新事务。事务内仍重新核验父令牌、会话、权限和有效期。一个请求在后端重试期间保留同一额度，退出后释放。不同进程、独立构造的存储实例和直接实现领域接口的自定义存储仍依赖存储事务隔离。

**重试边界**　只有后端能证明本轮因并发写入冲突而完整回滚，才允许有界重试。不能重试时返回 `ErrConflict`。回调返回的错误（包括版本冲突）、取消和提交结果未知均不重放。内置后端每次 Update 最多尝试 16 次，间隔带随机抖动。回调结果只在最终提交成功后有效。参见 [§8](#8-错误与提交结果)。

每次尝试从当前事务重新读取版本、有效期、撤销和消费记录，重置准备返回的结果。事务内只使用传入的读取器或事务，不嵌套访问同一存储。目录、策略、签名准备、网络请求和投递在事务外执行。归属判断必须是纯内存判断。事件随状态入队，提交成功后才交付凭据或通知宿主。

| 后端 | 部署与一致性 |
|---|---|
| [内存](../storage/memory/memory.go) | 读取不可变快照。按键验证读集，写入时仅复制受影响的分片。每个命名空间独立串行发布，纯入队可在提交时合并。事务回调在发布锁外执行，等待发布时可取消。取得锁后先验证读集，验证通过才创建新快照。清理扫描内存分片，到期时间相同的记录按键升序截断 |
| [PostgreSQL](../storage/db/postgres.go) | 主库可重复读快照。发布阶段按表、分区、键和队列取得有序事务锁，共享读与独占写覆盖缺失键。随后在 READ COMMITTED 下读取最新值复核，持锁至提交。所有写入端须使用同一适配器 |
| [MySQL](../storage/db/db.go) | 使用 InnoDB。先在可重复读快照执行回调，再在 SERIALIZABLE 事务中复核并提交，缩短缺失键间隙锁的持有时间。死锁或锁超时须确认回滚后才重试。更新租约返回零行时，锁定并核实当前值。行缺失或值不一致仍判冲突 |
| [SQLite](../storage/db/db.go) | 使用 WAL 与多连接。回调读取快照并暂存写入。释放快照连接后，同一 Store 的写事务排队进入发布阶段，等待期间可取消。跨实例仍由 SQLite 原生写锁与读集复核保证一致性 |
| [Redis](../storage/rdb/README.md) | 每条记录有版本。单次快照复用已读值和缺失结果。每次新增读取前复核已有读集。提交使用单次 Lua 比对读集并写入数据、期限和队列。读快照失效返回 ErrConflict，丢失提交回执返回 ErrCommitUnknown |

SQL 写事务在同一快照内复用已读取的值和缺失结果，优先返回本事务的暂存变更。重复读取返回独立的字节切片，仍检查调用上下文。只读事务不建立写入读集。见[并发与上下文回归测试](../storage/db/publication_test.go)。

SQL 执行回调时不持有数据库写锁。同一 Store 内，单键且无队列写入的操作在发布时短暂预留对应键，遇到冲突重跑时可在快照前预留该键。该协调不跨实例，正确性仍由数据库验证保证。发布事务会复查读到的值、缺失结果、队列查询和到期候选。PostgreSQL 原型中的 SERIALIZABLE 在独立插入的压测下出现 40001 重试耗尽，最终选择逐键锁和读集复核提供可串行化语义。哈希碰撞可能增加等待。队列游标由每个分区、每条队列的数据库记录分配，更新与任务插入同事务提交。普通 SQL 领取在发布时使用 FOR UPDATE SKIP LOCKED，严格领取不跳锁。SQLite 通过发布阶段的写锁实现同等校验。

宿主按 issuer、租户、角色和引擎为 KV 后端分配稳定的 `kv.Namespace`，分区不能替代数据库权限控制。多实例须共享权威状态。可用 `kv.Protect` 加密记录值，密钥必须恰好 32 字节。若要把分区前缀也绑定到密文，先包装物理存储，再在外层应用命名空间。更改密钥、前缀或包装顺序前需迁移已有记录。

**记录回收**　每条记录只有一个可替换的回收期限。SQL 使用期限列与索引，Redis 使用按纳秒排序的有序集合。过期提示只决定何时可以回收，账本仍按领域记录判断有效性。时间须能表示为有符号 Unix 纳秒，最小值保留为空时间。越界时返回 ErrInvalid。session 参与方随批准、兑换和设备轮询延长至最晚相关期限，退出入队时一并删除。已消费刷新令牌保留到族到期，单枚访问令牌撤销状态至少保留到它到期。任何派生令牌都不会晚于对应来源到期。旧的重复退出事件标记停止写入，退出待办、会话屏障和精确归档仍独立保存。

上游 RP 客户端在创建状态的同一事务登记过期时间。宿主须为其分配独立分区并按周期调用 `client.Cleanup(ctx, limit)`。该方法使用客户端的时钟和分区级 DeleteExpired。未提供 HTTPClient 时，默认超时为 10 秒。

**事务队列**　[QueueReader 和 QueueTx](../store/queue.go) 由领域 Reader 和 Tx 嵌入。应用队列应避开内置的 events、sessions、notifications、dead。队列名和调度元数据可见，kv.Protect 只加密任务内容及记录值。

| 操作 | 语义 |
|---|---|
| Enqueue | 与领域写入一起提交或回滚，复制输入。零 NotBefore 表示立即可领 |
| QueueSize、Jobs | 按同一快照读取，包含延期和租用项。After 使用上一页最后一条 Position，Limit 为 1 到 1000。页面不返回租约令牌 |
| Claim | 提供当前时间、正租期和领取上限。Ordered 要求 Limit 为 1，队首延期或被租用时返回空。普通领取只选择可用任务 |
| Ack、Release | 按队列、ID、租约令牌和当前时间复核，过期或所有权已变返回 ErrConflict。Ack 删除，Release 保留原顺序 |

重试、死信和重投通过同一事务中的 Ack 与 Enqueue 组合。重新入队会分配新的队列 ID 与位置，消费者使用稳定的 Event.ID 或 LogoutJob.EventID 去重。领取事务提交后再执行外部操作，确认时使用新事务和最新时间。各实例须保持时钟一致。一次失败的外部交付可能已产生业务效果。

### 6.1 授权事实与协议数据

[Grant](../model/grant.go) 和[内部令牌视图](../internal/ledger/grant.go) 使用不同的 `GrantID`、`ClientID`、`SubjectID`、`SessionRef` 和 `FamilyID`。账本保存授权类型、issuer、受众、范围、已验证的回调、客户端和主体版本。刷新族保留批准上限，访问令牌保存本次实际范围、受众、到期时间和归属。机器令牌使用独立的 `ServiceIdentity`，不填充用户信息。

[Interaction](../model/records.go) 在 Login、Consent 和 Logout 中只持有一种状态。确认随 Consent 消费或清理。批准时创建待兑换授权和授权码，RedeemBy 限定兑换窗口。首次兑换在同一事务中消费授权码、激活 Grant、写入凭据和事件。设备与交换直接创建已激活授权。ExpiresAt 在激活时固定，轮换不会延长。每个刷新族最多有一枚未消费的刷新凭据，已消费记录保留至授权到期。令牌验证依据 ExpiresAt，物理清理依据 RetainUntil。

| 操作 | 领域调用约定 |
|---|---|
| 登录、PAR 与设备申请 | `BeginLogin`、`PushAuthRequest`、`ConsumeAuthRequest` 和 `BeginDevice` 接收已核对的 `Client`，原调用中的 ID 字符串改为目录查询结果。账本仅用其 ID 与版本比对，权限以目录为准。同库在写事务内复查，外部目录在开启事务前复查 |
| 授权码 | `CodeGrant` 分开返回类型化授权与协议快照。Fosite 和 ZITADEL 只从快照恢复 PKCE、nonce、认证时间等协议字段。已批准的客户端、主体、范围和回调从账本恢复 |
| 发布和轮换 | `PublishWithRefresh`、`PublishExchange`、`PublishService`、`RotateRefresh` 分别使用 `RefreshIssue`、`ExchangeIssue`、`ServiceIssue`、`Rotation`。设备批准和轮询不再接收私有 JSON |
| 读取与撤销 | `InspectAccessToken` 返回 `AccessToken`，未命中时 ID 为空。`InspectRefreshToken` 返回带授权的刷新族，`InspectServiceToken` 返回机器身份。撤销使用类型化归属判断。`AccessToken.Grant.Scopes` 是批准上限，`AccessToken.Scopes` 和 `Access()` 仅包含该令牌的实际权限 |

### 6.2 第一阶段迁移边界

先按[宿主升级顺序](../tasks/spec-authxly-api-migration.md#旧宿主升级顺序)对齐根模块和所用子模块。Go 会选取依赖图要求的较高版本；仅把宿主的根模块写回维护版不能降级整组依赖。跨版本编译结果与回退条件见[验收记录](RELEASE_CANDIDATE.md#55-旧宿主迁移与回退演练)。

从 v0.2.0 至 v0.5.0 升级时保留已审核的客户端版本与授权类型，重新发起待处理的登录和同意。仓库演练采用新分区和重新授权，未验证原库滚动升级。

从维护版升级时新建隔离命名空间并重新授权。旧记录没有完整的类型、范围、受众或版本信息时，禁止用协议快照补齐。移交长期登记、主体状态、撤销记录、账号绑定和待办的步骤见[迁移方案](../tasks/spec-authxly-api-migration.md#7-数据交接切流与回退)。本阶段不提供自动数据迁移、双写或兼容读取。

## 7. 签名密钥与声明

[`ResolveSigningKey`](../keys.go) 要求活跃签名密钥在已发布集合中有匹配的 ID、算法和公钥。核心 `KeySet` 接受 `crypto.Signer`，支持 RS256、ES256 和 EdDSA。适配器有额外约束。

- Fosite 只消费 `Config.Keys`。静态 RSA 密钥可用 `NewRSAKeySet(privateDER, previousDER...)` 从 PKCS#1 数据构造，保留原密钥 ID。动态密钥通过 `NewRotatingKeySet` 装配。ID Token 和后通道退出共用签名入口。
- ZITADEL 的 `WithVerificationKeys` 补充 RS256 验证公钥，`WithKeySet` 动态提供 JWKS，未配置 `Config.Keys` 时签名仍由原生存储负责。配置后优先使用该密钥集的签名器、算法与 JWKS，发现时查询密钥失败返回 503 和 no-store。
- 轮换时先 `PrePublish`，待验证方刷新缓存后 `Switch(next, true)`，保留旧公钥直到旧令牌有效期、时钟偏差及缓存窗口都已过去，再 `Retire`。Fosite 发现文档和 JWKS 的缓存上限为 300 秒。

用 `Config.Claims` 注册一个来源。可以直接传 `ReadProfile` 或用 `ChainClaims` 组合多个来源。标准资料映射只在授权 `profile` 时提供姓名，在授权 `email` 时提供邮箱和验证状态。[`ClaimsSource`](../claims.go) 根据客户端、受众、已授范围和目标返回扩展声明，宿主自行控制业务字段的披露。`ChainClaims` 按顺序合并，后面的来源可覆盖同名扩展字段。协议保留字段由 `ReservedClaims()` 列出并过滤。

### 7.1 接入 KMS

`NewRemoteKey(pub, sign)` 接收带 ID、算法和验证公钥的 PublicKey。回调绑定同一密钥版本并传递调用上下文。RS256 输入 SHA-256 摘要，返回 PKCS#1 v1.5 签名。ES256 输入 SHA-256 摘要，返回 ASN.1 DER 签名。EdDSA 输入原始签名消息，返回 Ed25519 签名。避免在远端对已传入的摘要重复散列。库用公钥复验结果，转换 ECDSA 输出为 JOSE 格式。远程密钥的 Signer 字段为空，统一调用 SigningKey.Sign。

```go
key, err := ax.NewRemoteKey(pub, sign)
if err != nil {
    return err
}
cfg.Keys, err = ax.NewRotatingKeySet(key)
if err != nil {
    return err
}
```

使用宿主 SDK 实现 `sign(ctx context.Context, input []byte, opts crypto.SignerOpts) ([]byte, error)`，在回调中设置超时，传递取消。签名服务失败时不返回令牌。Fosite 在兑换事务前签名，凭据仍有效时可重新提交。ZITADEL 原生签名发生在兑换提交之后，失败时重新授权。业务日志不得直接输出回调的内部错误。双引擎验证见[远程签名测试](../internal/providercheck/remote_test.go)。

## 8. 错误与提交结果

Fosite 的令牌、设备授权和 PAR 入口只读取不超过 16 KiB 的 `application/x-www-form-urlencoded` 正文，不合并 URL 查询参数。下表列出机器授权的主要响应。其他端点有自己的协议错误，不能统一按 HTTP 状态重试。

| 条件 | HTTP 与协议错误 |
|---|---|
| 非法表单、超限正文、查询参数、重复的 `grant_type` | 400 `invalid_request` |
| 未启用的授权类型 | 400 `unsupported_grant_type` |
| 客户端认证失败 | 401 `invalid_client` |
| 缺少范围、范围未注册、重复或包含用户身份范围 | 400 `invalid_scope` |
| v1.2.0 资源格式、数量或许可不符 | 400 `invalid_target` |
| 机器策略拒绝 | 400 `access_denied` |
| 机器令牌写入时客户端状态不再允许签发 | 400 `invalid_grant` |
| 强制要求的证明缺失、证明非法或重放 | 400 `invalid_dpop_proof` |
| 机器授权依赖故障或令牌提交结果未知 | 503 `temporarily_unavailable`，不返回凭据 |

**浏览器流程的依赖故障**　授权入口的登录、会话或策略服务故障时，向已验证的 HTTPS 回调地址返回原 `state` 和协议错误，不签发授权码。Fosite 使用 `temporarily_unavailable`，包括静默授权签发前的策略复查。ZITADEL 使用 `server_error`。登录查询失败时，登录恢复返回 503。退出流程见 §9。两个引擎的登录和同意页面均由宿主处理，宿主须区分拒绝与服务故障，避免向客户端输出原始错误。

授权码兑换时，目录的 `VerifySecret`、会话检查、策略或签名密钥读取发生服务故障均返回 503，不交付令牌。ZITADEL 适配器在 `Publish` 前读取签名密钥，仅在本次请求复用。上述提交前故障恢复后，仍有效的原授权码可继续兑换。两个引擎在换码提交结果未知时返回 503，不交付令牌。ZITADEL 在换码提交后清理确认记录，清理结果未知时返回 503，其他清理故障返回 500。两种清理故障下授权码都已消费。原生签名和网络交付也可能在提交后失败，不能仅凭 HTTP 状态判断授权码是否已消费。

**存储错误**　无效参数（如空事务回调）返回 `ErrInvalid`。发生 `ErrConflict` 时重新读取状态，禁止自动覆盖旧客户端版本。后端无法判定提交结果时保留底层错误并附加 `ErrCommitUnknown`。即使底层错误同时匹配 `ErrDenied`，也要优先用 `errors.Is` 判断 `ErrCommitUnknown`。可用 `IsDenied(err)` 判断明确拒绝。提交结果未知时它返回 false，两个引擎的换码、UserInfo、内省和撤销端点均将这类目录故障映射为 503。Fosite 在设备授权、令牌交换和 DPoP 证明写入等路径返回 503，不交付凭据、不自动重放签发。可通过 Store.View 核对已有记录和宿主回执。查不到可能源于过期、撤销或清理，不能据此证明先前事务未提交。

Fosite 在发布授权码兑换结果前构建响应，事务成功后才写给客户端。事务不包含网络交付、宿主策略变更或外部副作用。只有能确定未提交时，才可按协议条件重新尝试。

## 9. 撤权与退出

`Admin.Grants` 和 `Admin.RevokeGrants` 按当前 issuer 限定查询。Subject、ClientID 和 SessionRef 取交集，按此顺序选择首个非空值作为主索引。三者都为空时不匹配。每页默认 50 条，上限 500。最多检查页大小四倍的候选，空页也可能带有 Next。分页之间不保持快照。

**v1.1.0 客户端索引**　新授权在创建事务中按客户端追加队列任务，随后才写事件。关闭事件记录不影响索引。主体和会话保留链表。旧授权无需回填，v1.0.2 仍写旧链表。以客户端为主索引时，先按位置升序读取队列，再从表头读取旧链表。两段共用页大小和扫描预算。其他主索引沿用链表。按页撤销时应处理到 Next 为空。需要立即使客户端已有授权失效时使用 `RevokeClientGrants`。

- 游标绑定筛选条件。旧版游标直接续读链表。新段完整保留 `uint64` 位置，从最后扫描位置之后读取，即使该位置已被清理仍可续读。旧段下一条记录被清理时返回 `ErrConflict`，从头查询并按 grantID 去重。无效游标或更换过滤条件返回 `ErrInvalid`。
- 清理先检查旧链接。仅当客户端链接缺失时才按分区、队列和授权标识计算任务 ID，核对任务内容后精确删除。两种索引都缺失或内容不匹配时，回滚当前清理事务并返回错误。
- KV 保留匹配 `^index/client/v1/[0-9a-f]{64}$` 的队列名。宿主通过 `Enqueue`、`Claim`、`Jobs`、`QueueSize`、`Ack`、`Release` 访问该名称均返回 `ErrInvalid`。其他 `index/` 名称不受影响。首次升级前执行[重名检查](API_FREEZE.md#v102-切换与回退)。
- Redis 纯追加只变更 `rev`。包含领取、释放、租约变更或删除的提交在同一脚本中更新该队列的 `rev` 和 `claimRev`。旧队列可缺少 `claimRev`。v1.0.2 继续校验 `rev`。从 v1.1.0 起，按 ID 命中持久化任务、无就绪过滤的持久化满页可只校验 `claimRev`。空页、未满页、点查未命中、队列长度、带就绪时间的领取、依赖暂存操作或尾序号的读取仍校验 `rev`。批量删除时，对其他 ID 的暂存操作不影响独立的持久化点查。同一事务已经依赖 `rev` 的队列不能降级。每次脚本读取先校验已有观察，再取新版本，提交时重新校验完整读集。
- MySQL 在可串行化发布事务中先锁定本次追加涉及的序号行，再校验业务读集，最后分配位置并写入任务。这样可以减少先锁定不存在的授权键间隙、再等待同一序号行造成的死锁。

列表包含未清理的撤销和过期记录。批量撤销每页独立提交，跳过已撤销和过期记录，首个撤销原因与事件一起提交。需要立即阻断该主体时使用 RevokeSubject。

| 操作 | 影响范围 |
|---|---|
| `RevokeToken`、`RevokeServiceToken` | 依据归属标记单枚令牌的 RevokedAt，保留至清理 |
| `RevokeGrant`、`RevokeFamily` | `RevokeGrant` 与授权码重用处理在同一事务内撤销对应刷新族。授权码快照清理后，仍可用原授权引用撤销刷新族。`RevokeFamily` 按族 ID 撤销 |
| `RevokeSubject`、`SetSubjectEnabled` | 更新主体版本，使旧绑定失效。重新启用不会恢复旧凭据 |
| `RevokeSession` | 阻断指定会话并登记退出工作。宿主负责实际结束会话，离线刷新例外见 §5.2 |

**管理端退出与待办交接**　`RevokeSession` 和 `ConfirmLogout` 在同一事务内写入会话阻断、退出待办、后通道任务和 `session.logout_pending`。重复撤销不会重复入队，已阻断会话的旧浏览器确认会被拒绝。宿主实际结束会话后调用 `CompleteLogout`，或由重试入口在结束成功后调用。只有首次完成才写入 `session.ended`。重复确认完成不再产生事件，阻断持续有效。

`v0.1.x` 和 RC.1 的管理端撤销可能在宿主结束会话前发出 `session.ended`，结束后再发出不同 ID 的同名事件。旧程序恢复任务时，单靠事件 ID 无法消除这两次业务效果。宿主须以稳定的退出操作标识补充去重。`LogoutPending` 和重试入口同时识别 `logout_pending/` 与旧 `logout/`。若旧管理端任务只有后者，完成后清除标记，保留已发出的事件，不重复写入。宿主的 `EndSession` 本身仍须幂等。

[RP 发起的退出](../internal/ssohttp/ssohttp.go)先查询宿主会话。未登录时，GET 返回 200，提交确认返回 403。若 `Login.Current` 报告服务故障，GET 和 POST 都返回 503，不重定向、不调用 `EndSession`，也不消费已有确认。服务恢复后仍可提交有效的原确认。

已登录时展示确认页。提交确认或取消时核对 Origin、浏览器、会话、交互 ID 和 CSRF。展示和提交时均核对目录中的 HTTPS 退出回调。移除地址、停用或目录故障时仅完成本地退出，不向外重定向。取消只消费确认记录。确认先在事务内阻断会话，再调用宿主 `EndSession`。若 `EndSession` 失败，返回 503，阻断状态和待办保留。此时确认已消费，宿主用 `Admin.RetryLogout` 或 `Worker.RunOnce` 重试，不能重复提交表单。结束会话操作必须幂等，且只作用于原 `SessionRef`。

Fosite 的[后通道退出](../contrib/fosite/logout.go)由宿主通过 `fosite.NewLogoutNotifier(authority, cfg, httpClient)` 构造回调，传给 `WorkerConfig.NotifyLogout`。启用 `Config.BackChannelLogout` 时必须配置 `EndSession`。发现文档按该能力开关公布支持。投递时查询同一目录的最新地址，停用、未登记或无目标时记入 `Skipped`，查询故障或登记无效时记入 `Failed` 并保留任务。重试时重新查询最新地址。rc.2 的 `DeliverBackChannelHTTP` 只向登记地址发起请求，即使宿主提供自定义 HTTP 客户端也不跟随重定向，不修改宿主的跳转策略。只有 200 和 204 算成功，3xx 按投递失败处理。RP 负责验签、校验声明、去重和清除本地会话。`ValidateLogoutTokenClaims` 只检查声明。中央退出不能保证立即清除所有 RP 的本地 Cookie。

## 10. 事件与恢复

[事件类型](../model/types.go)覆盖交互、授权、令牌、同意、设备、PAR 和退出。协议状态与对应事件在同一事务持久化。`GrantIssued` 是提交后的观察回调，可靠消费使用事件队列。事件引用只用于内部关联，日志不得包含凭据、令牌、Cookie、完整查询串或表单。

**事件记录开关**　默认记录事件。`admin.Outbox().SetEventRecording(ctx, false)` 在共享存储分区关闭新事件记录，传 true 恢复。内置 AppendEvent 在业务事务内读取开关。自定义后端应调用 `ax.AppendEvent` 以遵守相同约定。开关不清空积压或死信，不阻止重投，也不影响会话结束和后通道通知。关闭期间的事件不会补发。

宿主可以逐项调度下表任务，也可以通过 `admin.Worker(cfg)` 统一运行。构造函数不启动 goroutine。每次 `RunOnce(ctx)` 依次处理会话结束、后通道通知、事件投递和过期清理。前三项仅在配置相应回调时启用。默认每个队列最多处理 100 条，允许范围为 1 到 1000。单项失败时继续处理其他队列，返回 `WorkReport` 和合并错误。后通道投递失败的条目重新入队，同时计入错误。

**常驻调度**　`Run(ctx)` 为每个启用的队列和过期清理各启动一个循环，立即执行首批。同一队列默认串行，不同队列可并发。回调须支持并发、取消和幂等。取消后等待回调结束并返回 `context.Cause(ctx)`。每个租户、签发方与引擎使用独立存储分区。

**v1.1.0 并发投递**　`WorkerConfig.Concurrency` 对每个投递队列分别生效，`Run` 和 `RunOnce` 都遵守该设置。0、1 串行，2～32 限制同组回调数量，其他值返回 `ErrInvalid`。清理始终串行。三个队列都启用时，单个常驻 Worker 最多同时执行三倍配置数的回调。严格有序事件应单独使用 `Outbox.DeliverOrdered`。

- 一轮最多领取轮初队列长度与 `BatchSize` 的较小值。每组不超过剩余预算和并发上限，熔断探测只领取一条。领取事务提交后才启动回调。回调完成即逐条确认，确认顺序取决于回调完成顺序。
- 领取租约为 30 秒。回调使用父上下文截止时间、启动后 25 秒、租约到期前 5 秒三者中的最早值。剩余预算不足时不启动。确认时复核租约，已失效的任务可由其他 Worker 重新领取。
- 达到熔断阈值后，已启动的同组回调仍可确认，后续成功不会代替探测。持续失败时，每个队列首次熔断前最多启动 `10 + 有效并发数 − 1` 次回调。取消、存储错误或提交结果未知时停止本轮领取，取消并等待在途回调退出，未确认工作不计入成功。停止确认后仍收齐同组回调错误及会话完成写入的错误。`RunOnce` 和 `OnError` 保留 `ErrCommitUnknown`。未设置 `OnError` 时，停机期间收到的未知提交与取消原因一起返回。Worker 收到宿主回调的 `ErrCommitUnknown` 后保留原租约，停止本轮领取，即使错误同时匹配 `ErrNoLogoutTarget` 也不会按跳过确认或送入死信。宿主须在再次执行副作用前核对业务回执。使用稳定业务 ID 去重，不能假设回调只执行一次。

- **v1.0.1 常驻调度**　已确认满批后立即继续，零星回调失败不延迟下一批。未满批时等待 `Interval`，默认 1 分钟。`WorkReport.Backlog` 表示至少一个队列完成满批尝试。确认的重排、死信和跳过也计数。延期但未领取的任务不计数。满批不能保证仍有工作。
- 每次 `Run` 为每个投递队列独立累计连续失败。只在确认提交后更新计数，成功清零，跳过、空轮和未确认结果保持原值。连续失败 10 次后停止本轮领取。第 n 次熔断等待 `min(Interval × 2^(n−1), MaxBackoff)`，默认最长 5 分钟。到时只领取 1 条探测。成功立即恢复正常，失败再次熔断，无任务或跳过时按 `Interval` 等待下一次探测。多个通知目标共享队列熔断状态。
- 存储、领取、解码和确认错误会中断该队列本轮处理，独立按相同公式退避，存储恢复后重置存储失败次数。会话结束前查询待处理状态或结束后写入完成标记失败时，常驻 Worker 保留未确认任务，等待租约到期后恢复。清理队列只使用存储退避。`RunOnce` 和手动投递不启用熔断。
- 每条记录的 `RetryPolicy` 独立生效。默认尝试 5 次，间隔从 1 秒开始翻倍，最短累计等待 15 秒。单条事件可能在队列达到熔断阈值前进入死信。按可容忍的下游中断时间设置重试预算，实际再次投递还受轮询和队列长度影响。
- **WRK-2 行为变更**　失败默认不再终止 Run。需要旧策略时设 `StopOnError: true`，未设置 OnError 的未处理错误会终止 Run。已持久化的事件重试和死信仍可继续。Run 串行调用 OnError，不把消费者原始错误写入默认日志。未配置 OnError 和 Observer 时用 slog 上报队列与结果分类。

以下手动接口保留原调度方式，同一队列请只选一种调度器。

| 调用 | 处理规则 |
|---|---|
| [`Outbox.DeliverOrdered`](../outbox.go) | 使用实例 issuer 补充旧记录的空值。已记录的非空 issuer 与实例冲突时停止投递，返回 ErrConflict。事件至少一次投递，回调返回错误时释放租约，失败项保留在队首 |
| `Worker.RunOnce` | 批量重试结束宿主会话。失败项移到队尾，本轮返回错误。它与事件队列使用 30 秒租约，回调上下文超时为 25 秒 |
| [`Admin.DeliverLogoutJobs`](../admin.go) | 独立投递 RP 后通道通知。失败保留 `EventID` 并重新排队。检查报告中的失败数，允许重复投递 |
| `Store.DeleteExpired` | 整次调用共用一个截止时间和候选上限。到期即失效，物理删除可能滞后 |

**v1.0.1 分批清理**　`DeleteExpired` 的 limit 为 1～1000。Redis 和默认 KV 后端每个事务最多检查 20 个候选。内存和 SQL 驱动保持单事务，避免重复扫描或提交。分区与加密包装保留底层策略。重新安排截止时间会消耗候选预算，返回数量只计已确认删除的主记录。每个子批的删除和关联索引清理原子提交。后续子批出错不会撤销前批，调用方可能同时收到非零数量和错误。`WorkReport.Removed` 与观察器保留已确认数量。遇到 `ErrCommitUnknown` 时不累加该批、不自动重放，先核对权威存储。

使用 SQL 时请同步升级根模块和 `storage/db`。v1.0.0 的 SQL 驱动没有声明单事务策略，与 v1.0.1 根模块混用时会沿用未知 KV 的 20 条上限。

若消费者写入业务数据后、确认投递前退出，持久化队列会在租约到期后按原 `Event.ID` 重投，再处理后续事件。用 `UpdateOnce` 将去重记录和业务写入放进同一存储事务。回调可能重新执行，只有一次写入会提交。提交结果未知时只通过权威存储中的成功回执确认。外部服务调用仍需独立保证幂等。

`ReadyHandler` 检查存储可读性和宿主追加的检查。需要防止旧备份回滚时，在停止写入后用 `Checkpoint` 推进检查点，在备份之外保存预期值，恢复时用 `Ready` 比对。不要在启动时自动重建检查点。保留撤销状态和仍需验证的公钥。

**仅适用于 v0.1.x 维护版升级**　使用[维护版清单](RELEASE_CANDIDATE.md#54-维护版迁移基线)中的根模块和 Fosite 版本。维护线保留旧接口。升级到 `v0.6.0` 须按 [§6.2](#62-第一阶段迁移边界) 切换。部署前按下列顺序处理存量授权，避免新旧节点同时签发或刷新。

1. 核对交换策略。返回的目标受众须与请求一致，范围不得超出源令牌和客户端登记。设备批准迁移到独立的 `fosite.Devices` 服务。
2. 对旧版未记录实际收窄范围的访问令牌，切换前撤销受影响的令牌或刷新族。无法识别单枚令牌时，按可确认的授权范围撤销并重新授权。升级不会补写历史权限。
3. 保留旧授权的撤销和重用记录，直到关联凭据全部过期。新建的授权与刷新族关联随族清理。旧设备请求若未记录已登记客户端的版本，或批准记录缺少类型标识，须重新申请。
4. 切换后复核内省、UserInfo、目标受众和撤销状态。需要回退时先暂停相关授权流程，保留最新撤销状态，禁止用旧备份覆盖现有账本。

`authority.Maintenance()` 提供 `RebuildParticipants`、`RestoreLogout`、`ArchiveReceipt` 和 `ArchiveSession`。在停写分区执行历史记录修复。所有读端升级且超过保留期限后才可归档。切换引擎应隔离状态并等待旧交互结束。

### 10.1 失败隔离和死信

Worker 按每轮开始时的队列长度与 BatchSize 的较小值限制领取次数。延期和被租用的任务不占成功领取预算。会话结束、后通道通知和事件使用同一领取与确认机制。租约仍为 30 秒，消费超时为 25 秒。消费者失败后，同一事务更新失败次数和下次可投递时间，将记录移到队尾。默认首次失败后等待 1 秒，之后逐次翻倍，最长 1 分钟。RetryPolicy.MaxAttempts 默认 5，包含首次投递。实际再次投递受轮询间隔和队列长度影响。崩溃或确认结果未知不会在本轮自动重放。

会话结束和后通道通知失败时延迟到队尾，继续本批其他任务，始终保留重试机会。只有事件达到尝试上限后才原子移入死信队列。RunOnce 同时返回 WorkReport 和错误，Events、Retried、Dead 分别统计本轮已确认的成功、重排与死信数量。Outbox.Status 查看待投递和死信数量，Outbox.DeadLetter 查看首条死信及失败时间。修复消费端后，用 Outbox.Requeue 提交预期事件 ID，重置该记录的重试预算。不再需要投递的死信可用 `Outbox.Discard(ctx, id)` 永久删除。两项操作都校验 issuer 和队首 ID。队首已变化返回 ErrConflict，空队列返回 ErrNotFound。Discard 提交成功后通过 Admin 存储上的 Observer.Store 上报一次 `outbox.discard`。没有该包装时使用默认 slog。死信不写入错误文本。迁移时须单独交接原生队列及其顺序。回退旧程序前先处理或单独封存死信与延期事件，旧版本不会遵守这些重试期限。

失败隔离允许后续事件先完成。必须按顺序处理时继续使用 Outbox.DeliverOrdered，并为其分配独立队列。两种方式不要混用。

### 10.2 观测接口

Observer 同步接收 Observation，支持并发调用。端点记录名称、状态、结果和耗时。存储包装只在一次 View 或 Update 整体完成后上报，后端回调重试不重复记录。Attempts 包含首次写回调，queue.enqueue、queue.claim、queue.ack、queue.release 只统计最终提交的操作。Worker 记录各任务的确认数量和耗时。worker.run 在 RunOnce 每轮上报一次，在 Run 按各队列批次上报。LogObserver 使用标准库 slog，内置属性不包含 URL、令牌、用户标识、存储键、事件内容或原始错误。回调 panic 不改变操作结果。回调应快速返回，避免在回调中访问同一被观测存储。观测不承担可靠业务投递。

## 11. 验收

[A01 至 A26 的证据与限制](RELEASE_CANDIDATE.md#1-核心验收矩阵)集中维护在发布记录。A26 要求按具体记录的有效期验证精确边界。第三方实现可用 [`providertest.Run`](../providertest/suite.go) 检查实际 HTTP 处理器的协议行为。示例和测试命令见[复跑说明](RELEASE_CANDIDATE.md#51-自动化验收复跑)。

## 12. 宿主集成

### 12.1 多租户

[多 issuer 示例](../examples/multi_issuer.go)按预先配置的主机名和完整路径段匹配。未知租户返回 404，选择处理器后保留原始路径。ParseIssuer 要求 HTTPS，路径由非空的 ASCII 非保留字符段组成，不带尾斜杠、查询串、用户信息、片段、点段或转义。保留 /.well-known 前缀。Origin 只匹配浏览器序列化的源，交互记录与令牌仍使用完整 issuer。表单应使用 FormPrompt.Action 或 LogoutConfirmation.Action 作为提交地址。

以 `https://id.example/t/acme` 为例，[OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest) 地址为 `/t/acme/.well-known/openid-configuration`，[RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3) 元数据地址为 `/.well-known/oauth-authorization-server/t/acme`。浏览器提供方在这两个地址提供发现文档，机器入口仅提供后者。协议端点和宿主交互路径置于 `/t/acme` 下。ZITADEL 使用固定 issuer 的账本模式，其他原生 OP 仍按自身约定。宿主负责可信主机与代理配置，为每个 issuer、引擎分配独立命名空间，禁止从查询参数选择租户。

### 12.2 共享会话

同一登录态可服务于多个 RP，每个客户端仍有独立的同意和授权。宿主应对受影响的每个 issuer 和命名空间传播撤权。协议存储、宿主会话和策略系统之间没有分布式事务。

### 12.3 外部账号绑定

[`AccountLinker`](../contrib/oidcclient/linker.go) 按 `(Issuer, Subject)` 关联本地主体。邮箱和姓名只作资料，不按邮箱自动合并账号。上游回调验证通过后由宿主查找绑定、建立本地会话，再用原交互 ID 读取登录提示并通过同源 POST 恢复下游授权。完整流程见[联合登录测试](../internal/providercheck/m3_upstream_test.go)。
