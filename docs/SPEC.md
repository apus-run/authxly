# Authxly · 通用 Go 身份协议库与可替换事务存储

**实现基线 M1.7.1（发布候选）+ P1 M2.1–M2.5 + P2 M3–M7 · 路线与架构定位 R2 · 2026-12-28 · Go 1.27.5**

**先读 [Authxly 轻量接入与组合扩展规格](../tasks/spec-authxly-kiss.md)。** 该文档整理四个参考项目的取舍、工作区实现与发布状态，以及后续改动的验收和消融标准。

本文保留早期决策和里程碑记录。接口冻结范围见 §1.6，事务约束见 §6，长期演进原则见 §12，当前工作区变更见 §14。各引擎支持范围和发布步骤以[能力矩阵与发布说明](RELEASE_CANDIDATE.md)为准。已发布的根模块标签不代表所有子模块均已发布。

## 1. 依赖方向与装配

根模块只使用标准库。Core 定义可信宿主能力和授权状态转换。Provider 组合 OAuth2Provider 与 OIDCProvider。两个具体实现同时满足 http.Handler。库不提供默认引擎、全局注册表或统一协议工厂。Fosite 与 ZITADEL OIDC 均已执行互操作测试。使用其他实现时由宿主改装配代码，不保证不同协议实现能互读尚未完成的交互。

```mermaid
flowchart TB
    H["宿主"] --> P["可选 contrib/fosite"]
    H --> Z["可选 contrib/zitadel"]
    Z --> C
    Z --> O["ZITADEL OP 与原生 Storage"]
    H --> C["Core · Dependencies / Ledger"]
    P --> C
    P --> F["ory/fosite"]
    C --> S["authxly.Store / Tx"]
    H --> D["选择后端并包装"]
    D --> M["storage/memory"]
    M --> S
    D --> A["storage/db"]
    D --> B["storage/rdb"]
    A --> S
    B --> S
```

| 路径 | 实际责任 | 外部依赖 |
|---|---|---|
| 根包 | Current、Policy、SessionStatus、Consent、Ledger、Wrap | 无 |
| 根包 store.go | 两个接口、Update、Namespace、缺失错误 | 无 |
| storage/memory | 进程内事务 | 无 |
| storage/db | 基于 Gala components/db 的通用关系型 KV（Postgres/MySQL/SQLite），独立模块 | gala/components/db v0.21.3、gorm |
| storage/rdb | 基于 Gala components/rdb 的通用 Redis KV（Lua 原子事务），独立模块 | gala/components/rdb v0.21.3 |
| contrib/fosite | 浏览器和混合授权用 `New`，独立机器授权用 `NewService` | 独立模块，Fosite v0.49.0 等 |
| contrib/zitadel | 原生 OP、授权码存储适配、宿主交互 | 独立模块，ZITADEL OIDC v3.56.0 |
| examples | 独立编译的调用方 | 以本地 replace 接入 |

| Fosite 早期基线入口（M1.3） | 当时的行为 |
|---|---|
| GET /.well-known/openid-configuration、GET /jwks | 固定 HTTPS origin，RS256，静态密钥 |
| GET /authorize | 已登录宿主、精确回调、S256、静态 scope，调用宿主 Consent。未登录返回 401 |
| POST /approve | 同源、当前主体、会话、CSRF 和一次性 ID 绑定。支持同意或拒绝全部已展示范围 |
| POST /token | Basic 机密客户端，code 兑换。进程内执行，提交后返回成功 |
| GET /userinfo | Bearer、有效授权和登录态，按 profile 范围调用资料函数 |
| authxly.Ledger.RevokeSession | 可信宿主调用，阻断该引用并撤销派生授权，不替宿主结束登录 |

上表仅记录 M1.3 的接入范围。后续增加了可选登出、刷新令牌、动态密钥等能力，具体支持情况见[双引擎矩阵](RELEASE_CANDIDATE.md)。

### 1.1 Provider 决策记录 · M0.7

**公共接入点采用标准库 http.Handler。保留 Store 和 Tx 原签名。** 在服务启动处选择引擎、配置、存储和登录方式，构造成功后只传递 handler。Core 不增加同义接口、Provider 注册表、统一 Config 或全量 OAuth2/OIDC DTO。本节记录 M0.7 的决策，当前签名见 §1.5。以下函数可以留在宿主中。

```go
func MountProvider(mux *http.ServeMux, p http.Handler, mw ...authxly.Middleware) {
    mux.Handle("/", authxly.Wrap(p, mw...))
}
```

使用独立 issuer 的根路由。不要直接更改 URL 前缀而忽略 discovery 和回调地址。Wrap 从外向内组合。HTTP 层负责请求追踪、限流、耗时及状态码，避免记录请求体、认证头、授权码或令牌。需要主体、策略结果和事务提交状态的审计由宿主或引擎内部完成。HTTP 200 不能证明授权已持久化。

| 比较维度 | A · Handler | B · 类型化协议能力 |
|---|---|---|
| 实际边界 | 两个引擎的原生路由，标准客户端通过 TLS 调用 | 测试私有 exchanger.Token(ctx, grant)，只替换令牌兑换一步 |
| 可复用部分 | 同一 Wrap、RP、发现、验签、UserInfo | 同一 grant、装饰器入口及返回类型，能独立包装兑换 |
| 实现成本 | 挂载引擎和交互页面 | 额外维护 Basic、表单、请求上下文、错误映射和 JSON 字段 |
| 验证范围 | 两个完整的本地授权码流程 | 两个流程均通过进程内 HTTP 桥接。没有实现完整的无 HTTP 协议服务 |
| 取舍 | M0 公共契约 | 留在 internal/providercheck，不对外发布 |

**源码依据。** contrib/fosite/provider.go 的 New 注册 /authorize、/approve、/token、/userinfo，redeem 使用已验证的请求、Ledger 和宿主会话。ZITADEL v3.56.0 的 pkg/op/op.go 中 OpenIDProvider 嵌入 http.Handler，NewProvider 接受原生 Storage 和 issuer。其 example/server/storage/client.go 的 LoginURL 产生登录地址，登录后通过 op.AuthCallbackURL 回到引擎。两者可以共用 HTTP 入口，但登录步骤、协议存储和签发过程不同。直接对外公开引擎内部的 redeem 容易遗漏外层客户端校验。

**实验局限。** B 用 httptest.NewRequestWithContext 和 Recorder 调用原路由，保留原生校验。它只覆盖机密客户端 Basic、授权码、S256、access_token、token_type、id_token 及错误码，未映射 expires_in、响应头、扩展参数或完整错误描述。该桥接只用于比较，不能投产。两个方案传输路径不同，耗时不能直接比较。结果支持暂缓公共 DTO，不能证明原生类型化实现不可行。

### 1.2 替换边界与验收

1. Fosite 使用 fosite.New(config, deps)。依赖由宿主注入，使用 authxly.Store、Tx 及 Ledger。已有三个后端与双实例验证范围保持不变。
2. ZITADEL 注入带 Ledger 的原生 Storage 包装器。M0.8 接入步骤与限制见 §1.3。
3. 两侧共享宿主身份、策略和登录状态。各自负责协议状态与登录 UI，RP 通过 discovery 获取端点。
4. 如果出现真实的非 HTTP 调用方，先在消费包定义单一用例接口。两个引擎都能原生实现并保留客户端认证、事务、错误和扩展字段后，再评估提升到 Core。撤销、内省和退出按需独立评估，不强制所有提供方实现。

测试入口为 internal/providercheck/compare_test.go 的 TestCompare。两个引擎分别执行 handler、typed 及两种错误 verifier 场景。正常路径以 go-oidc 和 oauth2 校验 discovery、回调与 state、授权码兑换、JWKS 验签、issuer、audience、nonce、UserInfo 主体一致性。错误路径要求无令牌、HTTP 400 和非空错误码，本轮实测均为 invalid_grant。两套交互使用各自测试夹具，未验证统一登录 UI、跨引擎 SSO、完整协议一致性或故障切换。

### 1.3 M0.8 · ZITADEL 存储适配决策

**复用状态转换，保留引擎原生协议服务。** Core、Store、Tx、Ledger 均未变更。contrib/zitadel.Storage 通过嵌入 op.Storage 满足原生接口，只覆盖授权码闭环及需明确拒绝的分支。构造时仍需有效的原生实现，负责客户端注册与认证、签名密钥、算法、JWKS 等。原生 Health 不检查 Authxly 的数据库。测试使用上游示例提供这些原生服务，不能把它带入生产。

| ZITADEL 调用 | 复用点 | 边界 |
|---|---|---|
| CreateAuthRequest | Current、Bound、Ledger.Begin | 已登录主体，固定会话与授权时间。有效期十分钟 |
| Inspect、Confirm | Ledger.Pending、宿主 Consent | 当前会话查看，宿主负责同源及明确同意，适配器校验 CSRF。确认标志单独写入 |
| AuthRequestByID、SaveAuthCode | Ledger.Approve | 重新检查确认与绑定，单事务删除待办、写授权码摘要与事件。授权码一分钟 |
| AuthRequestByCode | Ledger.Code、Bound | 只读，原生引擎继续校验 PKCE 与客户端 |
| CreateAccessToken | Bound、Ledger.Publish | 单事务标记已用、写 opaque token ID 摘要及事件。有效期约 599 秒 |
| DeleteAuthRequest | Store.Delete | 清理确认标志，不删除重放判断所需记录 |
| SetUserinfoFromToken | Ledger.Token、Bound、Profile | 重新验证主体、会话、策略。仅测试无 Origin 的服务端调用 |

源码依据为 ZITADEL v3.56.0 的 pkg/op/storage.go、auth_request.go、token_code.go、token.go 及 userinfo.go。读取授权码发生在 verifier 校验之前。测试先提交错误 verifier，再以正确 verifier 兑换同一授权码。两个引擎均先返回 invalid_grant，随后成功。并发两次有效兑换只允许一个成功，Ledger 对检测到的重复使用会撤销派生授权，成功响应不能保证令牌随后仍然有效。

#### 组装顺序

以下为宿主装配片段。完整的测试调用见 internal/providercheck/compare_test.go 的 build 和 exercise。

```go
deps.Store = authxly.Namespace(authxly.Namespace(db, issuer), "zitadel/v1")
st, err := zitadel.NewStorage(native, deps, "api")
if err != nil { return nil, err }
p, err := op.NewProvider(cfg, st, op.StaticIssuer(issuer))
if err != nil { return nil, err }
login := hostLogin(p, st) // 由宿主实现
h, err := zitadel.New(p, login)
if err != nil { return nil, err }
return st.Browser(h), nil
```

Browser 必须包住登录入口与协议回调。GET 调用 Inspect，展示返回的可信字段并禁止缓存。POST 校验 Origin、用户选择与请求方法，再将表单 ID 和 CSRF 交给 Confirm，成功后使用 op.AuthCallbackURL。验证使用测试 JSON 页面，未交付生产登录 UI。为每个租户、issuer、引擎及不兼容版本分配独立 Namespace。切换引擎时保留旧流程至结束，不跨引擎读取授权码。

#### 共享会话的含义

TestShared 为两套独立 TLS 服务注入同一个 Authnly Manager、Authzly Engine、引用索引和物理 Store。测试客户端分别装入同一个已签发的宿主会话，协议状态分区。两侧验签、UserInfo 均成功后，宿主只注销一次，两侧再次访问 UserInfo 均失败。该实验没有模拟浏览器跨域传递 Cookie、RP 本地退出或第三方离线 JWT 撤销。测试宿主的会话与引用索引在进程内，持久化协议数据不会自动持久化宿主登录。生产环境需由宿主提供可共享的会话权威源。

#### 一致性限制与发布门槛

- 本版覆盖预先登录的机密 Web 客户端、code、S256、openid、nonce 和 opaque access token。限制客户端只启用该组合。M1.1 时 refresh、内省、原生撤销、原生退出未实现，M1.2 的 HTTP 覆盖见 §1.8，适配器对相应存储入口返回错误。上游发现文档可能仍公布端点，发布前需校准。
- Confirm 与 Approve 分两步。确认标志本身不能签发授权码，必须同时存在有效 pending。中断可能留下标志，需清理。发布事务不覆盖 OP 后续签名、响应输出、清理和宿主策略更新。签名失败可能已消费授权码，不能承诺全流程恰好一次。
- Authnly、Authzly 与存储没有分布式事务。Bound 能拦截后续请求，不能消除最后检查与提交之间的竞态。严格退出应由宿主对相关命名空间调用 Ledger.RevokeSession 并可靠补偿失败。跨分区原子退出未验证。
- 故障注入在事务内最后的 issued 事件写入处失败，断言本次无令牌、错误不透传注入文本，随后同码重试成功。此结论限确定回滚，不含提交结果未知。生产仍需做全路径错误脱敏、快照保护、过期清理、密钥轮换及端点一致性验证。

### 1.4 M0.10 · 三个协议接口与组合

**通用能力开箱即用，个性能力包装扩展。** 配置好引擎和必要的宿主能力即可直接使用。保留之前的构造器和原生路由。扩展一个操作只覆盖一个方法，业务专用状态和新增方法由宿主持有。Core 不注册业务插件，不维护第二套协议校验器。

| 目标 | 选择 | 调用边界 |
|---|---|---|
| 直接挂载 | *fosite.Provider 或 *zitadel.Provider | 兼容任意标准 HTTP 实现 |
| 全站统一处理 | Wrap 与 Middleware | 包含发现、JWKS、回调等所有入口 |
| 局部增强 | Provider 与 Decorator | Authorize、Token、Discovery、JWKS、UserInfo 五个 HTTP 操作 |
| 租户授权、会话与资料 | Policy、SessionStatus、ProfileFunc | 依赖可信身份及范围的规则放到宿主判断处 |
| 持久化扩展 | Store 和 Tx | 影响数据语义时同时覆盖事务内外 |
| 自定义 Provider | 原生 handler 加 Routes.Decorate | 宿主声明端点路径，不依赖两个参考引擎 |

#### 为什么需要显式分派

Go 嵌入会提升方法。直接嵌入一个带 ServeHTTP 的结构体，再声明同名 Token，原有 ServeHTTP 内部仍调用它自己的接收者。这里由 Routes.Decorate 在启动时从内向外构造链，请求到达时用最外层 Provider 选择方法。未覆盖的方法由嵌入接口逐层转发，最后把原始请求交回原生 handler。每条链独立，原始对象不变。

```go
// OAuth2Provider handles authorization and token exchange.
type OAuth2Provider interface {
	Authorize(http.ResponseWriter, *http.Request)
	Token(http.ResponseWriter, *http.Request)
}

// OIDCProvider exposes issuer metadata, public keys and UserInfo.
type OIDCProvider interface {
	Discovery(http.ResponseWriter, *http.Request)
	JWKS(http.ResponseWriter, *http.Request)
	UserInfo(http.ResponseWriter, *http.Request)
}

type Provider interface {
	OAuth2Provider
	OIDCProvider
}

// Decorator wraps one provider at assembly time. Its result must be concurrency safe.
type Decorator func(Provider) Provider
```

这是 HTTP 方法级契约。Token 在客户端认证和 PKCE 校验之前接收请求，包装器不能把请求字段当成已验证的身份。内部签发、跨方法调用和引擎直接调用不经过这条链。§1.1 的类型化兑换桥接只留在实验里。需要修改签发行为时应使用引擎扩展点，或提供自定义实现。

#### 直接使用、单层、组合

```go
// base 已由 fosite.New 创建，可以直接挂载。
var direct http.Handler = base
single, err := base.Decorate(meter.Decorate)
if err != nil { return err }
combined, err := base.Decorate(meter.Decorate, gate, audit)
if err != nil { return err }
// direct、single、combined 为三种可独立使用的入口。实际部署只暴露选定的入口。
```

ZITADEL 使用 zitadel.NewDecorated(opInstance, login, ds...)，再调用 st.Browser(h)。路径来自原生 OP 配置。也可以先用 zitadel.New 获取具体指针再调用 Decorate。Fosite 的路由、发现文档与包装器使用同一组路径常量。

第三方实现可以直接使用下列适配方式。

```go
routes := authxly.Routes{
    Authorize: "/authorize",
    Token: "/exchange",
    UserInfo: "/me",
}
h, err := routes.Decorate(customHandler, outer, inner)
```

Routes 按挂载后的 URL.Path 精确匹配，原生引擎判断 HTTP 动词。回调、授权确认走原生路由。Discovery 默认 /.well-known/openid-configuration，JWKS 默认 /jwks，ZITADEL 从 OP 读取实际密钥路径。自定义路由必须独占五个路径，不得设置旁路别名。只提供部分端点的服务可以继续用普通 http.Handler 和 Wrap。配置时拒绝重复、非绝对路径和空装饰器。零层普通 handler 原样返回。对同时实现 Provider 与 http.Handler 的对象调用 Routes.Decorate，即使没有额外包装也会显式分派，避免嵌入的 ServeHTTP 跳过外层方法。

#### 已编译示例 · examples/decorate.go

下面的计数器只覆盖 Token。Count 属于用户自己的类型。保留具体句柄，避免在多层包装后依赖类型断言。统计的是尝试次数，不能用作成功签发的审计证据。

```go
package consumer

import (
	"net/http"
	"sync/atomic"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
)

// TokenMeter belongs to the host. Keep its concrete handle for custom methods.
type TokenMeter struct{ requests atomic.Uint64 }

func (m *TokenMeter) Count() uint64 { return m.requests.Load() }

func (m *TokenMeter) Decorate(next ax.Provider) ax.Provider {
	return metered{Provider: next, meter: m}
}

type metered struct {
	ax.Provider
	meter *TokenMeter
}

func (m metered) Token(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		m.meter.requests.Add(1)
	}
	m.Provider.Token(w, r)
}

// Count attempts before invoking the host-supplied policy layer.
func Measured(base *fosite.Provider, m *TokenMeter, policy ax.Decorator) (http.Handler, error) {
	return base.Decorate(m.Decorate, policy)
}
```

#### 运行规则与证据

- 多层调用先进入最外层，返回时顺序相反。共享状态必须支持并发。每次请求只委托一次，保持原方法、路径与请求体。短路需要自行输出完整的错误响应及缓存策略，返回后不得再次写响应。
- TestCustomProvider 使用自定义 handler 验证 Authorize 局部替换、同一实例两条独立链、零层、回调与发现透传。TestRejectConfiguration 验证错误装配。
- 两个引擎的 layers 场景使用外层 Token A、UserInfo U、一次性阻断和内层 Token B。第一次只进入 A 和阻断层，返回 503。第二次用同一码重试，顺序为 A 进入、B 进入、原生兑换、B 返回、A 返回。随后完成 ID Token 验签与 UserInfo，U 恰好执行一次。ZITADEL 使用 /tenant/exchange。未覆盖的 Authorize 与登录交互仍由引擎负责。
- 正式发布前仍需逐个确认自定义路由映射、部署前缀、允许的方法和错误格式。业务级授权必须在可信宿主或协议引擎内执行，不能只依赖路径分派。

### 1.5 独立使用、组合与迁移

| 调用方 | 最小依赖 | 说明 |
|---|---|---|
| 只挂授权和兑换 | OAuth2Provider | 只实现两个方法 |
| 只挂发现、密钥和用户资料 | OIDCProvider | 只实现三个方法。该分组不能单独完成 OIDC 登录 |
| 组合及局部覆盖 | Provider | Go 接口嵌入，不要求实现 ServeHTTP |
| HTTP 挂载与全局包装 | http.Handler | 原有 Wrap、Middleware 不变 |

以下示例由 examples/composition.go 编译验证。独立挂载只用于所选端点，需保持原有宿主会话、回调与审批路径。组合时推荐在同一个 issuer 下分别包装同一引擎的两组能力。

```go
package consumer

import (
	"net/http"

	ax "github.com/apus-run/authxly"
)

// Composite keeps the two capabilities independent. The host must ensure
// that the issuer, client, signing keys and grant state agree.
type Composite struct {
	ax.OAuth2Provider
	ax.OIDCProvider
}

var _ ax.Provider = Composite{}

// Each function accepts only the methods it needs.
func MountOAuth2(mux *http.ServeMux, p ax.OAuth2Provider) {
	mux.HandleFunc("GET /authorize", p.Authorize)
	mux.HandleFunc("POST /token", p.Token)
}
func MountOIDC(mux *http.ServeMux, p ax.OIDCProvider) {
	mux.HandleFunc("GET /.well-known/openid-configuration", p.Discovery)
	mux.HandleFunc("GET /jwks", p.JWKS)
	mux.HandleFunc("GET /userinfo", p.UserInfo)
}

// Mount these paths only when they match the issuer's advertised URLs.
// Keep login, approval and callback routes available via fallback.
func Combined(o ax.OAuth2Provider, i ax.OIDCProvider, fallback http.Handler, ds ...ax.Decorator) (http.Handler, error) {
	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	return routes.Handler(Composite{o, i}, fallback, ds...)
}
```

- Routes.Bind 把现有 HTTP 路由转换为五个方法。请求路径必须与对应方法一致，错配返回 404，绝不把 Token 请求转给另一端点。它不会自动补足引擎缺失的协议功能。
- Routes.Handler 接受显式组合的 Provider 和后备 http.Handler。用户可以在未覆盖的方法中原样委托，或只实现一个能力组。后备为空时其他路径返回 404。直接把组合对象内嵌的 ServeHTTP 交给路由可能跳过覆盖，应挂载 Handler 返回值。
- authxly.Provider 从 http.Handler 别名改为五方法接口。以前仅持有 HTTP 服务的变量改用 http.Handler。保留 Endpoints 作为已弃用的 Provider 别名，旧三方法手写实现需补 Discovery 和 JWKS，或使用窄接口。Routes 使用带字段名的结构体字面量。
- fosite.New 仍返回 *fosite.Provider。zitadel.New 现返回 *zitadel.Provider，原有 HTTP 调用可继续使用。若此前保存构造函数为返回 http.Handler 的函数变量，需调整函数类型。zitadel.NewDecorated 保留原签名。Current、SessionStatus、Policy、ProfileFunc、Store、Tx 均未改名。
- TestIndependentAndCombined 使用只实现两方法和三方法的独立类型，验证单独挂载、未注册路由 404、组合后只替换 Token。TestBoundProvider 验证双接口对象不绕过外层 JWKS。
- 两个真实引擎各自执行 compose。包装器仅持有其所需接口，组合后按顺序观测 Discovery、Authorize、Token、JWKS、UserInfo 各一次，并由客户端完成验签。ZITADEL 覆盖 /tenant/exchange 和 /tenant/keys。没有将两个不同 issuer 拼成同一个服务。自由组合依赖宿主保证 issuer、客户端、签名密钥、授权状态、会话及端点元数据一致。

### 1.6 M0.11 · 三个 Provider 接口冻结

**冻结三个公开接口的方法名、参数和返回值。** OAuth2Provider 包含 Authorize、Token，OIDCProvider 包含 Discovery、JWKS、UserInfo，Provider 组合两组能力。五个方法都接收 http.ResponseWriter 和 *http.Request，无返回值。具体类型可以增加自己的方法。Core 不会为租户、审计等需求扩大接口。新增场景先在消费方使用嵌入、Decorator 或已有宿主契约。变更上述方法集须单独评估兼容性并提供迁移说明。

冻结范围不含构造器签名、存储格式、默认配置、已弃用别名及协议行为。新代码使用 Provider，不再依赖 Endpoints。Store、Tx、Current、SessionStatus、Policy、ProfileFunc 保留原名和契约。本版本不增加公共接口或第三方根模块依赖。

**如何判断兼容。** contract_test.go 从外部消费包独立声明三份预期方法集，逐个验证双向可赋值关系。增加必需方法会影响第三方实现，删除或改签名会影响调用方。在独立副本中给 OAuth2Provider 新增方法、删除 Token、给 Token 加 error 返回值，三次均被测试拒绝。证据见 FREEZE.txt。此测试检查结构，协议行为继续由真实登录测试覆盖。

#### 从最小示例开始

从源码根目录执行以下命令。第一条仅需 Go 1.27.5 和标准库。示例中的 handler 仅模拟 204 响应，没有监听端口或签发令牌。

```sh
go test -v -count=1 -run 'TestFrozenProviderContracts|ExampleRoutes_Decorate' .
(cd examples && go test -v -run TestIndependentAndCombined ./...)
(cd internal/providercheck && go test -race -v -run 'TestAssembly|TestCompare/.*/(compose|layers)' ./...)
```

第一条示例的断言是响应码 204 和一次 Token 调用。替换 stub 时使用已有的真实引擎实例，配置好宿主和必要的外层中间件。标准接口的编译示例见 examples/composition.go。引擎端点可能有自定义路径，使用引擎自带的 Decorate 可以避免手工复制路由。

```go
package authxly_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	ax "github.com/apus-run/authxly"
)

type meter struct {
	ax.Provider
	count *atomic.Int64
}

func (m meter) Token(w http.ResponseWriter, r *http.Request) {
	m.count.Add(1)
	m.Provider.Token(w, r)
}

// This isolated example demonstrates dispatch only. The stub issues no tokens.
func ExampleRoutes_Decorate() {
	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	stub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	var calls atomic.Int64
	h, err := routes.Decorate(stub, func(next ax.Provider) ax.Provider { return meter{next, &calls} })
	if err != nil {
		panic(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/token", nil))
	fmt.Println(w.Code, calls.Load())
	// Output: 204 1
}
```

#### 装配失败处理

| 阶段 | 具体行为 | 宿主处理 |
|---|---|---|
| Routes.Bind、Decorate、Handler | 拒绝空值及带类型的空指针或空函数。Handler 允许显式 nil 作为默认 404 后备 | 在监听前检查 error |
| 路由校验 | 零层与多层均检查五个路径。错误说明冲突字段，省略实际输入值 | 修正相应字段。单纯挂载 http.Handler 无需创建 Routes |
| 装饰链 | 先扫描所有 nil 装饰函数，再从内向外构造。返回空结果时指明原参数中的零基下标 | 构造器避免外部副作用，已执行的构造器不会被自动撤销 |
| 双引擎 | 共享 Store、Login、Status、Policy 顶层空值检查，错误包含依赖名 | 依赖自身仍须检查连接、配置、就绪状态 |
| Fosite | 分别指出 issuer、audience、secret 长度、clients、Consent 和错误客户端下标 | 启动失败时修正配置，避免把敏感输入写入日志 |

以上反射检查只发生在装配期。包装器内部持有的空字段、第三方构造器 panic 和运行时依赖失效仍属各自实现责任。未改变授权码事务、密钥、签发和跨进程退出语义。

### 1.7 M1 第一批 · 生产可靠性

M0 已结束。三个协议接口继续冻结。以下实现状态优先于历史阶段记录。新增能力保留在 Ledger、协议适配器及宿主，Core 不启动后台任务，也不读取密钥文件。

#### 同意与拒绝

- Fosite 现有表单提交 id、csrf 表示同意，拒绝按钮额外提交 decision=deny。仅接受同源 POST。拒绝时从待办恢复原始请求，复核注册回调，调用 Ledger.Deny。见 examples/mount.go。
- ZITADEL 宿主在同源 POST 校验之后明确区分两个操作。同意调用 Confirm 并进入原生回调，拒绝调用 Storage.Deny(ctx,id,csrf)，成功后用 http.Redirect(w,r,dest,303) 返回 RP。宿主应拒绝未知操作及重复字段。示例见 internal/providercheck/compare_test.go，测试页面只用于本地验证。
- Ledger.Deny 只接受可信适配器从已验证待办恢复的 redirect 与 state。事务重查会话、证明、时间及确认标志，消费待办。成功时返回 access_denied、原 state，不附带 code。ZITADEL 确认也在事务内检查待办和确认标志，拒绝重复确认。确认后仍需原生回调生成授权码。提交结果不明时禁止猜测成功。
- TestCompare 的两组 deny 用例验证返回地址、303、state、错误值、无 code、重复拒绝 403 且无跳转。交互页面样式、拒绝审计和多语言提示由宿主负责。

#### 过期清理

```go
ledger := authxly.Ledger{Store: scopedStore}
removed, err := ledger.Cleanup(ctx, 100)
```

使用相同的 issuer 与引擎命名空间。宿主可从每分钟一次开始，根据吞吐调整，每队列每次最多处理 limit 条，范围 1 到 1000。返回已提交删除的主记录数，零不表示队列为空。每条单独提交，错误时保留之前的进度。监控耗时与错误，限制并行调度。

- Begin、Approve、Publish 各自在原事务中追加持久化 FIFO 索引。三个独立队列使用 expiry/p、expiry/g、expiry/t。无需扫描接口。清理前重读当前有效期，按队首顺序推进，允许物理删除延迟。
- 待办十分钟。授权码仍只允许一分钟内兑换，授权记录还承担令牌关联与重复兑换判断，统一延后约 661 秒回收。令牌索引约 600 秒回收，在线有效性独立由 Ledger 检查。无论清理任务是否运行，过期记录都不能恢复有效。
- 仅覆盖本版新写入的索引。升级前的无索引历史记录需按后端单独迁移或在旧授权彻底过期后整体退役旧分区。审计事件、会话撤销标志、从未完成原生回调的孤立确认标志仍需独立保留与清理策略。FIFO 要求各实例时钟同步。每次写入增加索引和尾计数器更新，生产前应压测热点。
- storage/storetest/expiry.go 在独立命名空间检查分批清理、未过期记录保留及物理删除。测试直接调整夹具时间，不改变线上时钟。

#### 签名密钥轮换

本版实现宿主控制的分阶段轮换。每次生成新的不可变配置与 Provider，先验证成功再切流，密钥由宿主安全保管。没有新增全局密钥注册表。

1. 预发布。保持 A 签名，在所有实例的 JWKS 增加 B 公钥。等待客户端最大缓存期和传播时间。
2. 切换。以 B 签名，保留 A 公钥。确认新令牌 kid 与发现端点一致。轮换时保持 issuer、授权状态、客户端配置和协议加密密钥稳定。
3. 退役。自最后一次 A 签名起，等待最长令牌有效期、允许时钟偏差及缓存传播窗口，再移除 A 公钥。泄露事件需要单独应急处置。

Fosite 的 Config.Key 仍使用 PKCS#1 DER 私钥，VerificationKeys 为额外 RSA 公钥的 PKCS#1 DER 切片，不要重复放入当前公钥。kid 为公钥 DER 的 SHA-256 十六进制摘要。测试用真实 ID Token 验证 kid、切换后旧签名、重复密钥拒绝与退役。首次从无 kid 版本升级须先确认 RP 兼容多密钥。

ZITADEL 使用 zitadel.WithVerificationKeys(ctx, native, previousKeys...) 装饰原生 Storage，再传给 NewStorage。保持原生 SigningKey 与 ID，仅附加 RS256 验证公钥。TestZitadelOverlap 验证两个原生 signer 对测试载荷的签名与过渡期公钥、重复 ID 和退役。未模拟在线集群切换、KMS 或真实客户端缓存。两个引擎不可混用 issuer 的签名状态。

### 1.8 M1.2 · 访问令牌内省与单枚撤销

**接入决策。** 使用 Dependencies.ResourceAuth 同时启用两条 HTTP 路由，默认 nil。未新增 Provider 方法、协议框架、配置注册表或持久化接口。M1.1 的具名字段初始化可继续使用；使用未命名字段的结构体字面量需改为具名字段。§12.5 的 OptionalRoutes、tokenState 是历史预览，正式实现以此节为准。

```go
// 在构造引擎之前绑定宿主函数。新旧配置通过重新构造切换。
func EnableTokenServices(d authxly.Dependencies,
    authenticate func(context.Context, string, string) (string, error),
) authxly.Dependencies {
    d.ResourceAuth = authenticate
    return d
}
```

回调接收已解码的资源服务 ID、密钥，成功返回唯一可信 audience。凭据无效返回 authxly.ErrDenied，依赖不可用返回其他错误。禁止信任表单中的受众或直接把传入 ID 当作受众。宿主负责资源凭据校验、限流、轮换和审计，务必与普通客户端凭据分域。普通客户端撤销自身令牌时使用引擎的客户端注册，不调用资源服务认证。参考 internal/providercheck/services_test.go 的凭据仅用于隔离测试。

| 场景 | Fosite | ZITADEL |
|---|---|---|
| 接入 | 在 fosite.New 前设置 deps | 在 zitadel.NewStorage 前设置 deps。该对象直接交给 op.NewProvider，再经 zitadel.New 与 Storage.Browser 挂载 |
| 内省 | POST /introspect | 默认 POST /oauth/introspect，读取原生端点配置 |
| 撤销 | POST /revoke | 默认 POST /revoke，读取原生端点配置 |
| 外部值映射 | SHA-256 摘要定位现有绑定 | 原生 Crypto().Decrypt 解出 ID 与主体，校验主体并按内部 ID 摘要查询 |
| 认证 | 固定客户端表，恒定时间比较 secret | 仅机密 Basic 客户端，委托原生 AuthorizeClientIDSecret |

ZITADEL v3.56.0 的 pkg/op/userinfo.go 中 getTokenIDAndSubject 未导出。适配器复用原生解密并按该版本 opaque 格式拆分字段，未复制加密算法。升级依赖必须复验。仅覆盖当前 ID 与主体不含冒号的格式。原生 token_intospection.go 将存储错误折叠为 inactive，当前适配器通过外层路由保留 503。未接入 Authxly Storage 的纯原生 OP 保持自身行为。若需额外包装存储，应先包装原生 base 再构造 NewStorage，避免隐藏实际类型。所有请求都必须经过最终挂载的 handler。自定义路径不可与其他端点冲突，外部发现地址须与反向代理配置一致。

#### HTTP 行为与处理边界

1. 客户端从 discovery 读取真实地址，启用时公布 client_secret_basic，关闭时不公布相关字段。资源侧和客户端侧使用不同凭据。仅接受 HTTPS 部署下的 POST 表单，Basic 凭据按表单编码。请求体上限 16 KiB。只接受单值 token 以及可选 token_type_hint，提示不影响授权判断。禁止在 URL、日志或追踪中输出令牌。
2. 缺少凭据或认证失败返回 401，错误方法 405，参数错误 400。内省无效目标只返回 200 和 {"active":false}。有效时返回 active、iss、sub、client_id、aud、scope、exp、token_type。单受众，返回授权绑定的范围；业务对象级权限继续交给业务系统。拒绝结果与故障分开，所有响应 no-store。
3. Lookup 通过 Ledger.InspectToken 原子读取令牌到期时间、授权与会话阻断状态。随后执行宿主 Bound 复核会话和策略，无正向缓存。SessionStatus 对确定注销应返回 false,nil，策略明确拒绝应返回 false,nil。凭据服务、存储或策略不可用返回 503，调用方拒绝访问。ZITADEL 原生客户端认证后端无法区分错误时统一拒绝为 401。
4. Ledger.RevokeToken(ctx, key, owns) 在同一 Tx 内读取、验证归属、删除 t/ 记录并写撤销事件。owns 仅解析内存载荷，不得递归访问存储或调用网络。失败回滚，确认提交后返回 200 空体。未知、归属不符、过期、重复撤销均返回相同结果，不改变其他授权。已删除记录的清理索引会在原计划时间推进。授权重用防护继续保留。
5. 撤销后新读取立即失效。已经完成状态读取的并发请求可能先完成，未承诺跨宿主分布式事务。客户端收到提交不确定的错误可以重新提交相同撤销请求。撤销不会结束登录、撤回已签发 ID Token 或让 RP 本地 Cookie 立即消失。

#### 本轮验证与未覆盖项

- TestCompare 的 services 场景使用两个 Basic 客户端和同一登录会话签发两枚令牌，覆盖受众隔离、错误凭据、资源认证故障、缺失参数、非持有方撤销、重复撤销、UserInfo 复核、宿主注销。其他模式检查未启用时不公告端点。
- storage/storetest/revoke.go 注入最后事件写入失败并验证令牌保留，再并发四次撤销，验证授权记录与事件仍在。TestRevokeAcrossPools 检查同一 PostgreSQL 主库的独立连接池提交可见性。
- M1.2 按静态客户端及单受众验收。当时尚未提供动态客户端禁用版本、Refresh Token 撤销、跨主库一致性、集群故障转移或完整标准符合性认证。不得将 A14 的授权签发竞态、A16 的整个 Grant 撤销视为已由单枚令牌测试完全覆盖。

### 1.9 M1.3 · 客户端视图与授权生命周期

管理操作由可信宿主鉴权。管理端和同一 Provider 使用同一个已隔离的 Store。无需新 Provider、注册中心、扫描索引或常驻任务。两个参考实现默认执行版本检查。业务系统可在调用 Ledger 前包装权限、审计与审批。

```go
// 在宿主函数中，ctx、raw、issuer、tenant 和 deps 由宿主提供。
deps.Store = authxly.Namespace(authxly.Namespace(raw, issuer), tenant)
admin := authxly.Ledger{Store: deps.Store}
v, found, err := admin.LookupClient(ctx, "web")
if err != nil { return err }
if !found {
    v = authxly.ClientView{
        ID: "web", Enabled: true,
        RedirectURIs: []string{"https://rp.example.org/callback"},
        Scopes: []string{"openid", "profile"}, Audiences: []string{"api"},
    }
    v, err = admin.SaveClient(ctx, v)
    if err != nil { return err }
}
// 在单独的禁用操作中使用刚刚读取的版本。
v.Enabled = false
_, err = admin.SaveClient(ctx, v)
return err
```

| 宿主操作 | 语义 |
|---|---|
| LookupClient(ctx, id) | 返回视图、是否存在、错误。直接使用方法值满足预览签名。未建视图时沿用引擎注册。 |
| SaveClient(ctx, view) | 空 Revision 创建，更新时携带读取版本，全量替换并返回新视图。ErrConflict 要重新读取并确认变更。每次成功写入均使该客户端旧授权失效。恢复时显式设置 Enabled=true。 |
| SetSubjectEnabled(ctx, sub, enabled) | 状态变化时切换主体版本，重复设置相同状态无副作用。禁用期间拒绝新交互。恢复后只接受新发起的授权。 |
| RevokeSubject(ctx, sub) | 保持启停状态，更新主体版本，一次撤回该主体已有授权。 |
| RevokeGrant(ctx, grantRef) | 原子标记整份授权失效并写事件。不存在或重复撤销返回成功。仅作用于已提交的 Grant，不预留未来引用。 |

**接入边界。** 客户端视图按请求从 Store 读取，可在线创建、修改、禁用及恢复。回调精确匹配 HTTPS 地址，受众与所有 scope 均须允许。有效能力取视图、引擎原生登记和宿主策略的交集。新原生客户端和凭据仍由引擎配置，不能单靠 SaveClient 添加密钥或扩展原生范围。未实现 RFC 7591/7592 管理端点。LogoutRedirectURIs 仅保存，M1.4 才消费。客户端停用不等同于删除引擎凭据。

**有效性。** BeginAccess 在同一事务中读取主体和客户端版本并写入待确认记录。Pending、Deny、Approve 复核，批准后绑定到 Grant。Code、Publish、InspectToken 继续校验，UserInfo 和内省共享令牌判定。Publish 与 RevokeGrant 由 Store 事务序列化，两个操作均提交后令牌必定无效。已经完成的读取和离线验证的 ID Token 不可追溯撤回。M1.3 仍为一份 Grant 一枚 Access Token，未覆盖刷新令牌。恢复不强制重新登录，宿主如需同时退出应终止 Authnly 会话。

**引用。** 在构造引擎前可设置 Dependencies.GrantIssued。提交后同步通知内部引用与 Access，宿主按租户保存映射。禁止交给 RP 或写普通日志。通知不是可靠投递，进程崩溃可能丢失映射。回调应快速返回且不能 panic。不要用令牌值代替内部引用。

**上线与隔离。** 每个发行者、租户、引擎选择稳定独立的命名空间，禁止从未验证参数选租户。宿主负责会话、密钥、管理员权限和凭据隔离。已有部署需保留原前缀或受控迁移。禁止直接删除或回滚版本记录，空版本表示首次管理前的状态。升级时停止旧写入，未绑定版本的 M1.2 交互和授权失效，需重新授权。低层 Ledger.Begin 为独立存储调用保留，不检查主体或客户端，定制 Provider 必须接入 BeginAccess。

**复验。** storetest 的 Management 用同名主体、客户端、会话、授权及令牌检查租户隔离，覆盖过期版本写入、范围及回调限制、旧交互、旧码、并发发布和撤销。TestCompare/manage 连续走四轮真实授权，分别整份撤销、停启客户端、停启主体和新授权，逐轮复查内省及 UserInfo。TestShared 在第二租户执行相同管理操作后复查第一租户。A20 的独立密钥运维与完整宿主隔离仍需部署验证。

### 1.10 M1.4 · SSO 与当前会话退出

**接入决策。** `Dependencies` 增加三个可选字段：`BeginLogin`、`EndSession` 与 `Logout`，默认均为 `nil`（保持向后兼容）。三个冻结 Provider 接口与 `Store`/`Tx` 保持不变。仅当 `EndSession != nil` 时在发现文档公布 `end_session_endpoint` 并挂载 `/logout`；未配置时返回 404 且不宣告该端点（A22）。

| 能力 | 落点 | 关键约束 |
|---|---|---|
| 浏览器绑定 | 内部 `internal/ssohttp`（`__Host-ax_bind`） | `Secure`、`HttpOnly`、`Path=/`、`SameSite=Lax`。授权、登录恢复、同意、退出确认均校验同一浏览器摘要与 CSRF、同源 `Origin`（A25） |
| 静默登录与重新认证 | `Identity.SatisfiesAuth` + 双引擎 `/authorize` | 支持 `prompt=none`/`login`/`consent` 与 `max_age`。`prompt=none` 绝不渲染 UI，按状态返回 `login_required`/`access_denied`/`consent_required`；非法值返回 `invalid_request`（A05–A06） |
| 登录挂起与恢复 | `Ledger.BeginLogin`、`PeekLogin`、`CompleteLogin` | 未登录或需重新认证时挂起至 `l/<digest>` 并调用 `BeginLogin(w, r, LoginRequest)`（仅传一次性句柄，不传任意 returnURL）。Fosite 经 `GET /authorize/resume?id=<handle>` 恢复；ZITADEL 由宿主 `/login` 调用 `Storage.InspectLogin` / `CompleteLogin` 恢复（A03–A05） |
| 当前会话退出与容错重试 | `ssohttp.LogoutService` + `Ledger.BeginLogoutConfirm`、`ConfirmLogout`、`CompleteLogout`、`LogoutPending`、`RetryEndSession` | `GET /logout`（及 RP 表单 `POST /logout` 携带 `id_token_hint`）仅渲染确认页，无状态变更；按 `ClientView.LogoutRedirectURIs` 精确校验退出回调。确认 `POST /logout` 先原子写撤销屏障 `f/<ref>` 与 `logout_pending/<ref>`，再调用 `EndSession(ctx, ref)`。`EndSession` 超时或失败返回 503 并保留屏障与待处理记录，宿主通过 `RetryEndSession` 按原 `sessionRef` 幂等重试，不误退新会话，且不影响其他设备（A17–A18） |
| 过期清理 | `Ledger.Cleanup` | 同步纳入 `l`（登录交互）与 `lc`（退出确认）FIFO 过期队列 |

**复验。** 根包 `sso_test.go` 与 `internal/ssohttp/ssohttp_test.go` 已在本机通过 `go vet` 与 `go test -race`（覆盖 A04–A06、A17–A18、A25）。双引擎完整集成用例位于 `internal/providercheck/sso_test.go`（`TestSSOM14`），需在宿主 Go 1.27 环境下执行验证。

### 1.11 M1.5 · 宿主集成

**接入决策。** 根包新增 `Profile` 结构与可选 `Dependencies.ReadProfile`（向后兼容旧 `ProfileFunc`），并通过 `Dependencies.UserClaims` 统一按已授 scope（`profile` / `email`）过滤声明、禁止覆盖 `sub` 等保留字段。提取独立子模块 `contrib/authnly` 与 `contrib/authzly`，零侵入根包依赖。

| 能力 | 落点 | 关键约束 |
|---|---|---|
| 资料声明扩展 | `provider.go`（`Profile`、`ReadProfile`、`Dependencies.UserClaims`）+ 双引擎 `UserInfo` | `profile` 仅释放 `name`，`email` 仅释放 `email` 与非空 `email_verified`；纯 OAuth 请求同时拒绝 `profile` 与 `email` |
| 统一拒绝与错误响应 | `contrib/fosite/provider.go`、`contrib/zitadel/storage.go` | 已验证回调的授权请求遇策略拒绝统一返回 `access_denied`，遇依赖故障统一返回 `temporarily_unavailable` / `server_error`（A10–A11） |
| Authnly 会话适配 | `contrib/authnly`（独立模块） | 实现 `Current`、`SessionStatus`、`EndSession` 与 `Login` 元数据编解码；提供 `RefIndex` 扩展点及 `MemoryRefIndex` 默认实现 |
| Authzly 策略适配 | `contrib/authzly`（独立模块） | 实现 `Policy`，经 `BatchCheck` 逐 scope 校验；区分显式拒绝 `(false, nil)` 与引擎故障 `(false, err)`（A10–A11） |
| 安全交互 UI 与装配示例 | `examples/hostui.go`、`examples/hostui_test.go` | 提供防 XSS、带 `Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、严格 CSP 的同意/登录/退出页面模板与 `MountFull` 装配示例（A07、A25） |

### 1.12 M1.6 · 故障与运维

**接入决策。** 全部运维与容错能力均落在根包 `ops.go` 与现有 `Ledger` 上，保持根模块零外部依赖、三个冻结 Provider 接口及 `Store`/`Tx` 签名不变。`Ledger` 以具名字段向后兼容方式扩展 `Issuer` 与可选时钟注入 `Now func() time.Time`。

| 能力 | 落点 | 关键约束 |
|---|---|---|
| 事务性 Outbox 与可靠投递 | `ops.go`（`Event`、`Deliver`、`Ledger.DeliverEvents`、`Ledger.OutboxOldest`）+ `ledger.go`/`lifecycle.go`/`management.go`/`sso.go` | 在同一 `Tx` 内发射 §10 全部 10 类标准事件，仅含不透明引用，绝不携带原始令牌、密钥或表单（A23）。`DeliverEvents` 在事务外按 FIFO 投递，消费失败不推进游标，恢复后以原 `Event.ID` 幂等重试（A24） |
| 提交结果未知核查 | `Ledger.Committed(ctx, kind, ref)` | 支持 `grant`、`token`、`revoke_session`、`logout_pending`，避免事务结果未知时盲目重试有状态写操作（A13） |
| 精确时钟边界与孤立标志清理 | `Ledger.Now` + `lifecycle.go`（`Cleanup`） | 统一使用 `l.now()` 判定 `now == expires_at` 立即失效（A26）；`Cleanup` 同步回收过期或已消费交互残留的孤立 `confirmed/<id>` 标志 |
| 静态快照加密保护 | `ProtectStore(store, key)` | 基于标准库 AES-256-GCM（`v1:` 前缀），将记录键绑定为 AAD 防止跨键移植与密文篡改，可与 `Namespace` 任意组合 |
| 只读就绪探针 | `Ready`、`ReadyHandler` | 零写入副作用检查存储与宿主自定义检查项（如签名密钥可用性）；健康返回 200 ok JSON，故障返回脱敏 503 unavailable JSON 与 `Cache-Control: no-store` |

## 2. 职责与依赖

| 对象 | 唯一权威来源 | Authxly 如何使用 | 禁止重复建设 |
|---|---|---|---|
| 账号、机构、任职、账号状态 | Hurry IAM 或独立宿主 | 获取不可变主体 ID、认证时间、可释放声明 | 用户表、密码校验、MFA、组织树 |
| 浏览器登录、在线设备、登录续期 | Authnly 或宿主已有会话服务 | 通过 Current 与 SessionStatus 查询当前会话，退出时精确终止当前会话 | 第二个浏览器登录 Cookie、设备表、登录 Token |
| 应用可用性、用户可申请范围 | 宿主策略，可接 Authzly | 每次关键决策调用 Policy，输入应用、主体、目标、动作 | 复制角色树、重写 RBAC 或数据权限 |
| OAuth 客户端配置、密钥凭据 | 宿主客户端台账 | 通过 Clients 获取只读快照、委托验证客户端 | 再建一套应用管理后台或保存明文 secret |
| 登录交互事务、Consent、Code、Grant、OAuth Token | Authxly | 协议存储与状态机 | 让 Authnly 的本地 Token 兼任 OAuth 凭证 |
| OIDC 声明映射、签发、发现 | Authxly + 宿主 Claims / KeySet | 按允许清单发布声明，签名材料由宿主管理 | 复制完整用户档案、私钥管理平台 |
| HTTP 服务与中间件 | Gala 或原生 Go 服务 | 挂载 Handler，接日志、追踪、依赖注入 | 在 Gala 再做授权服务器 |
| RP 本地会话 | 各业务应用 | RP 校验 ID Token 后自己建立 | 将 OP Cookie 分发至所有业务域 |
| 风险决策、审批、报表与留存 | Hurry IAM | 订阅事件、调用管理用例 | 将审批、控制台代码放进协议库 |

**已核实边界。** Authnly core v0.2.1 的公开声明包括 `LoginWithRefresh`、`GetTokenState`、`Logout`、`LogoutByDevice` 和 `LogoutByLoginID`。它的 `Authorizer` 按 loginID 与 Authority 判断，不能据此推定支持资源关系或行级授权。Authnly 的 `AtomicStore` 面向 TokenState 与 Session，不能替代授权码兑换事务。已核对 Authzly 的类型化请求和 Gala 原生会话与 Casbin 接口，见 §15。

### 2.1 接入规则

1. 如果 Gala 已装配 Authnly，适配器直接读取可信认证上下文。若 Gala 使用自有认证组件，按需实现 Current、SessionStatus 和退出能力。每个 issuer 只能选一个登录态来源。
2. 参考装配使用 Authzly，Gala 仅透传可信上下文。已有 Gala authz 的部署可单选 Casbin 适配。不得将两次判定简单取并集。
3. Authnly 本地刷新与 OAuth 离线刷新属于不同信任关系。两者独立命名、受众、有效期、撤销和存储。退出 OP 不隐式退出其他设备。
4. Scope 表达应用获准请求的能力上限。资源服务仍必须校验当前租户、对象、动作和业务状态。`case.read` 不表示可读取所有案件。
5. 不提供独立的 `authxly/gin` 和 `authxly/gala` 中间件副本。标准 Handler 能直接挂载时保持零适配代码。确有需要的桥接代码先放 `hurry/infra/identity`，有第二个消费者再提取。

## 3. 参考场景与信任边界

固定 `issuer=https://id.example.org`。调解应用 A 和签署应用 B 使用不同 client_id、回调地址和后端凭据。相同自然人在另一租户使用另一发行方与独立会话。

```mermaid
sequenceDiagram
    participant U as 浏览器
    participant A as 应用 A / BFF
    participant P as Authxly
    participant H as 宿主登录与同意页
    participant B as 应用 B / BFF
    U->>A: 打开案件
    A-->>U: 跳转 OP，保存本次 state、nonce、verifier
    U->>P: GET /authorize
    P-->>U: 303 到固定交互页
    U->>H: 登录并确认 A 申请的范围
    H->>P: Complete，重新读取受信会话
    P-->>U: 303 到 A 登记的回调
    U->>A: code、state、iss
    A->>P: 后端兑换，携带 verifier
    P-->>A: access_token 与 id_token
    A-->>U: 建立 A 本地会话
    U->>B: 打开签署中心
    B-->>U: 发起独立授权
    U->>P: GET /authorize
    P->>H: 获取同一 OP 会话
    H-->>P: 已认证，检查时效
    P-->>U: 确认 B 的独立授权
```

B 重复 A 的回调和兑换步骤。B 不接收 A 的令牌。SSO 的验收是第二个应用不要求重新输入凭据，不能以跳过授权同意作为验收条件。全流程使用顶层跳转，不依赖第三方 Cookie 或隐藏 iframe。

| 操作 | OP 登录 | A 的 Grant | B 的 Grant | 应用本地 Cookie |
|---|---|---|---|---|
| A 本地退出 | 保留 | 默认保留，应用可另撤销 | 保留 | 只清 A |
| 用户撤销 A | 保留 | 立即失效 | 保留 | A 需自行处理后续拒绝 |
| RP 发起 OP 退出并确认 | 结束当前会话 | 同一会话派生的授权撤销 | 同一会话派生的授权撤销 | 发起方负责本地退出，其余 RP 不保证同步 |
| 账号停用 | 宿主终止对应身份会话 | 当前租户内全部撤销 | 同左 | 后续受保护请求必须重新校验 |

## 4. HTTP 协议合同

下列路径相对无路径前缀的固定 issuer。M1 禁止路径型 issuer、动态 Host 推导、任意代理头拼接地址。回调与端点均为 HTTPS，开发测试用本地 TLS。

| 方法与路径 | 调用者 | 成功结果 | 关键约束 |
|---|---|---|---|
| GET `/.well-known/openid-configuration` | RP | 200 JSON | 只声明已实现能力 |
| GET `/.well-known/oauth-authorization-server` | OAuth client | 200 JSON | 与 OIDC 共用元数据源 |
| GET `/jwks` | RP | 200 JWK Set | 仅公开验证密钥，支持 ETag |
| GET `/authorize` | 浏览器 | 303 交互或回调 | 限 code + query，严格校验 |
| POST `/token` | BFF | 200 JSON | form，client_secret_basic，PKCE |
| GET / POST `/userinfo` | OIDC 客户端 | 200 JSON | Authorization Bearer，要求 openid |
| POST `/introspect` | 已登记的资源服务 | 200 JSON | 专属凭据和受众约束 |
| POST `/revoke` | 客户端 | 200 空响应 | 只允许撤销自己的令牌 |
| GET / POST `/logout` | RP / 浏览器 | 确认页或 303 | GET 不产生状态变更 |
| GET / POST `/interaction` | 浏览器 | 宿主页面、303 | 宿主独立挂载，非协议 API |

### 4.1 客户端与元数据

每个客户端必须有唯一 ID、显示名称、启用状态、不可变版本号或单调修订号、回调列表、退出回调列表、唯一资源受众、允许的 scopes。M1 使用 `client_secret_basic`；客户端凭据验证委托给宿主，不在 Client 中返回 secret。资源服务凭据独立登记，绑定允许查询的 audience。客户端被禁用时禁止新签发和内省激活。

发现文档至少包含以下 OIDC 元数据，OAuth 文档按 RFC 8414 提取兼容字段。自定义 scopes 从注册表生成。以下以固定示例为准。

```json
{
  "issuer": "https://id.example.org",
  "authorization_endpoint": "https://id.example.org/authorize",
  "token_endpoint": "https://id.example.org/token",
  "userinfo_endpoint": "https://id.example.org/userinfo",
  "jwks_uri": "https://id.example.org/jwks",
  "introspection_endpoint": "https://id.example.org/introspect",
  "revocation_endpoint": "https://id.example.org/revoke",
  "end_session_endpoint": "https://id.example.org/logout",
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
  "code_challenge_methods_supported": ["S256"],
  "scopes_supported": ["openid", "profile", "email", "case.read"],
  "claims_supported": ["iss", "sub", "aud", "iat", "exp", "auth_time", "nonce", "name", "email", "email_verified"],
  "authorization_response_iss_parameter_supported": true,
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
```

### 4.2 授权请求与交互

1. 校验请求大小、编码、单值参数重复、`client_id` 与启用状态。要求显式 `redirect_uri`，同已登记完整字符串精确匹配，不做路径折叠、通配、前缀判断或二次解码。注册时拒绝 fragment、userinfo、控制字符和与响应参数重名的查询键。无法信任回调时在 OP 本地报错。
2. 要求 `response_type=code`、非空 `state`、非空 `scope`、`code_challenge_method=S256` 和合法 challenge。OIDC 由 `openid` 触发，本项目额外要求非空 nonce。纯 OAuth 不签 ID Token，不放行身份声明 scope。拒绝未支持的协议模式、`request`、`request_uri`，普通未知扩展遵照标准忽略。
3. RP 将 state、nonce、verifier 与发起浏览器绑定并一次性消费。OP 仅原样回传 state；成功和可重定向的错误均携带 `iss`。RP 先校验 state 和 issuer，再向预配置的 token 端点兑换。
4. 生成短期交互 ID，服务端保存已验证请求。绑定独立浏览器随机值的摘要，不能仅凭 URL 中的 ID 完成交互。多标签页共享浏览器绑定但使用独立事务、CSRF 和 RP state。交互页仅接收不透明句柄，不接收任意 return_url。
5. 宿主通过 Current 识别当前身份。普通请求复用有效会话；`prompt=login` 或 `max_age=0` 必须有本事务的新认证证明。其他 max_age 按真实 AuthTime 计算。`prompt=consent` 强制展示同意。`none` 不与其他值组合，禁止展示页面，缺登录返回 `login_required`、缺同意返回 `consent_required`。未支持的 prompt 值返回 invalid_request；即使已有会话，M1 也要求每次明确同意。
6. 本地策略允许的集合为“请求范围 ∩ 客户端登记范围 ∩ 主体当前可用范围”。未注册范围返回 `invalid_scope`，策略拒绝返回 `access_denied`。用户可缩小可选项，不得扩权；OIDC 必须保留 openid。显示应用名称、回调域、数据用途、当前账号和机构，允许明确拒绝。
7. 提交时重新读取用户、客户端版本与策略。身份变化、版本变化或已超时要求重新开始。拒绝同样消费事务。批准时原子消费交互并创建 Grant 与 Code，然后 303 返回预先保存的回调。所有登录 POST 后禁止使用 307/308 转交表单内容。

### 4.3 兑换、声明与资源访问

- `/token` 只接受表单 POST，禁止凭据同时来自多个位置。先验证客户端，再校验 grant_type、code、原始 redirect_uri、client_id、issuer、事务有效期与 verifier。PKCE 完全委托标准实现。用户、会话、应用和授权状态在签发前复核。任何绑定失败均不签发。
- 示例响应如下，尖括号为占位值。OAuth 请求省略 `id_token`。响应携带 `Cache-Control: no-store` 与 `Pragma: no-cache`。

```json
{
  "access_token": "<opaque>",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "openid profile case.read",
  "id_token": "<signed-id-token>"
}
```

- ID Token 必含 `iss, sub, aud, iat, exp, nonce, auth_time`。aud 为单一 client_id；sub 由宿主提供、在 issuer 内稳定且永不回收，不能取邮箱、手机号、用户名或可变部门号。RP 以 `(iss,sub)` 为主体键。角色、菜单、案件列表禁止放入 ID Token。
- RP 通过成熟 OIDC 客户端固定 issuer、允许的算法和受信 JWKS，校验签名、受众、时效、nonce、要求的认证时效及适用时的 azp / at_hash。不得根据令牌内任意 URL 动态加载密钥。ID Token 不作 API Bearer。
- UserInfo 仅接受请求头中的 Bearer。基础返回 sub，profile 可返回 name，email 可返回 email 与真实验证状态。缺少可靠来源时省略可选声明。调用方必须比对 UserInfo 与 ID Token 的 sub。Claims 返回值禁止覆盖标准保留字段。
- M1 使用不透明 Access Token。资源服务用自己的凭据内省；active=true 要求有效令牌、匹配资源、活跃 Grant、启用的主体与客户端、有效来源会话和当前策略。业务 API 继续做对象级检查。未知、过期、撤销或资源不匹配统一返回 `{"active":false}`，不披露主体。依赖不可用时 503，资源服务拒绝访问，不能缓存为永久拒绝。首版不缓存正向判定。
- 示例有效内省响应：`{"active":true,"iss":"https://id.example.org","sub":"u_17","client_id":"case-web","aud":"case-api","scope":"case.read","exp":1893456000,"token_type":"Bearer"}`。仅向业务资源返回其对应 scope。
- `/revoke` 对已认证客户端提交的未知或已失效令牌返回 200；外部客户端令牌不产生变更、不暴露归属。撤销 Access Token 仅影响该 Token；撤销 Grant 影响其所有派生凭证。

### 4.4 退出与异步失效

1. RP 先结束本地会话，然后向 OP 提交退出请求。优先表单 POST 提交 `id_token_hint`，避免日志泄漏。按 RP-Initiated Logout 核验提示令牌签名、issuer、client、主体和与当前或最近 OP 会话的关联；过期提示不能充当登录证明。
2. M1 总是要求用户确认。通过已验证提示或已知 client_id 校验退出回调；未注册或无法确认客户端时不跳转。确认 POST 验证 CSRF、浏览器绑定、当前 SessionRef。取消不撤权。有效回调原样返回 state，否则停留在本地完成页。
3. 对当前会话写入撤销标记、使相关 Grant 失效并写事件，随后用宿主 End 结束精确会话。End 失败保留拒绝标记、提示部分完成，使用同一会话引用重试，禁止误终止随后新登录的会话。
4. 宿主主动注销、设备下线时同步调用 `RevokeSession`。账号禁用时先在身份源拒绝，再调用 `RevokeSubject`。事件丢失时仍由在线状态复核兜底。恢复账号不得复活旧授权。
5. M2 才加入 Back-Channel Logout。届时增加 sid、注册通知端点、签名通知、接收端幂等与重试；在完成前 UI 仅显示“统一登录已退出”，不承诺所有 RP 本地会话已删除。

## 5. 实际接入

### 5.1 外部消费方

以下代码来自已编译的 examples/mount.go。池由宿主打开并关闭，部署时显式执行 postgres.New(db).Migrate(ctx)。本示例使用 issuer 作为命名空间，跨租户必须使用可信配置的唯一空间 ID。不要在请求过程中切换数据库 search_path。静态 Config 要求固定 HTTPS origin、Audience、32 字节以上独立高熵协议密钥与客户端密钥、至少 2048 位 PKCS#1 DER RSA 私钥，禁止记录配置。

```go
// Package consumer demonstrates host assembly. Run migrations separately.
package consumer

import (
	"database/sql"
	ax "github.com/apus-run/authxly"
	opimpl "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/postgres"
	"html/template"
	"net/http"
)

var _ ax.Store = (*postgres.Store)(nil)

func Mount(mux *http.ServeMux, db *sql.DB, c opimpl.Config, login ax.Current, status ax.SessionStatus, policy ax.Policy) error {
	page := template.Must(template.New("consent").Parse(`<p>{{.Subject}} · {{.ClientID}}</p>{{range .Scopes}}<p>{{.}}</p>{{end}}<form method="post" action="/approve"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>同意</button></form>`))
	op, e := opimpl.New(c, ax.Dependencies{Store: ax.Namespace(postgres.New(db), c.Issuer), Login: login, Status: status, Policy: policy, Consent: func(w http.ResponseWriter, r *http.Request, v ax.Consent) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")
		_ = page.Execute(w, v)
	}})
	if e != nil {
		return e
	}
	mux.Handle("/", op)
	return nil
}

```

### 5.2 独立替换

- 切至 bbolt 时宿主以 bbolt.Open 打开本地数据库，用 storage/bbolt.New(db) 替换 postgres.New(db)，保留命名空间。测试 TestBoltFlow 运行同一 runFlow。无须更改 Provider 内部代码。
- 选用 ZITADEL 见 §1.2。自行实现时按需导入根包和存储包。以自己的 http.Handler 消费 Dependencies；若复用 Ledger，必须先验证协议请求，再调用 Approve 或 Publish。Core 本身不会自动暴露 OAuth 端点。
- 使用 CurrentFunc、StatusFunc、PolicyFunc 适配已有函数。WithSession 在 Policy 之前检查登录状态，Wrap 的参数顺序由最外到最内。Consent 只展示可信输入，POST /approve 只传 id 与 csrf。
- 登录源与策略从宿主传入。固定范围、回调、主体、会话和有效期不可通过外部包装扩大。改变存储语义的包装器要覆盖 BeginTx 与 Tx 内部 CRUD。Namespace 是可执行示例。

```go
// Package authxly provides host contracts and storage transitions for composable identity providers.
package authxly

import (
	"context"

	"net/http"
)

// Consent contains display fields and two one-use form values for POST /approve.
type Consent struct {
	ID, CSRF, ClientID, Subject string
	Scopes                      []string
}
type Dependencies struct {
	// GrantIssued receives an internal grant reference after commit. Never expose it to the RP.
	GrantIssued func(context.Context, string, Access)
	Consent     func(http.ResponseWriter, *http.Request, Consent)
	Store       Store
	Login       Current
	Status      SessionStatus
	Policy      Policy
	Profile     ProfileFunc
	// ResourceAuth enables introspection and revocation together. Return the authenticated
	// resource audience, ErrDenied for invalid credentials, or an operational error.
	ResourceAuth func(ctx context.Context, id, secret string) (string, error)
}

func (h Dependencies) Bound(ctx context.Context, ref string, a Access) error {
	return Check(ctx, WithSession(h.Policy, h.Status, ref), a)
}

type Middleware func(http.Handler) http.Handler

func Wrap(h http.Handler, outerToInner ...Middleware) http.Handler {
	for i := len(outerToInner) - 1; i >= 0; i-- {
		h = outerToInner[i](h)
	}
	return h
}

```

## 6. 两个存储接口


```go
package authxly

import (
	"context"
	"strconv"
)

type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	BeginTx(context.Context) (Tx, error)
}
type Tx interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	Commit() error
	Rollback() error
}

// Update never retries a callback.
func Update(c context.Context, s Store, fn func(Tx) error) error {
	t, e := s.BeginTx(c)
	if e != nil {
		return e
	}
	defer t.Rollback()
	if e = fn(t); e != nil {
		return e
	}
	if e = c.Err(); e != nil {
		return e
	}
	return t.Commit()
}

// Namespace applies identical length-delimited prefixes inside and outside Tx.
// Use a stable issuer/tenant identifier. It is not a database ACL.
func Namespace(store Store, id string) Store {
	return scoped{store, strconv.Itoa(len(id)) + ":" + id + ":"}
}

type scoped struct {
	Store
	p string
}

func (s scoped) Get(c context.Context, k string) ([]byte, error) { return s.Store.Get(c, s.p+k) }
func (s scoped) Set(c context.Context, k string, v []byte) error { return s.Store.Set(c, s.p+k, v) }
func (s scoped) Delete(c context.Context, k string) error        { return s.Store.Delete(c, s.p+k) }
func (s scoped) BeginTx(c context.Context) (Tx, error) {
	t, e := s.Store.BeginTx(c)
	if e != nil {
		return nil, e
	}
	return scopedTx{t, s.p}, nil
}

type scopedTx struct {
	Tx
	p string
}

func (s scopedTx) Get(c context.Context, k string) ([]byte, error) { return s.Tx.Get(c, s.p+k) }
func (s scopedTx) Set(c context.Context, k string, v []byte) error { return s.Tx.Set(c, s.p+k, v) }
func (s scopedTx) Delete(c context.Context, k string) error        { return s.Tx.Delete(c, s.p+k) }

```

### 6.1 行为合同

Store 可并发调用。Tx 单一所有者，事务中只操作该 Tx，禁止嵌套。Get 返回独立字节，缺失为 ErrNotFound。Set 新增或覆盖，调用后可复用输入缓冲。Delete 幂等。使用短、非空、无 NUL 的 UTF-8 key。统一使用非空字节序列作为协议记录。不得依赖实现对极端键长的一致行为。

仅有六个方法名不能证明隔离正确。事务必须支持读己之写、缺失键竞争保护、原子多键提交和回滚。一次性操作允许并发时只提交一个成功者。BeginTx 上下文取消后不得成功提交尚未提交的事务。Commit 或 Rollback 后实例不可继续使用。Update 遇错回滚，不重试回调。提交结果未知时不得盲重试。仅有单键原子指令的实现不能直接承诺兼容。

### 6.2 上层组合

Ledger 是具体结构体，只有 Store 依赖，不是第三个存储接口。可透过 authxly.Namespace 包装不同租户的键，普通 CRUD 与事务使用相同的长度前缀。命名空间仅用于分区，宿主仍负责权限与数据库隔离。

| 键 | 转换与保证 |
|---|---|
| p/交互摘要 | Begin 创建，Pending 比对会话、证明与十分钟窗口。证明还绑定 issuer、audience、subject |
| g/码摘要 | Approve 在同一事务检查阻断、删除待确认项、写入快照和 approved 事件。有效期一分钟 |
| t/令牌摘要 | Publish 复核码和屏障，更新 used、创建索引与 issued 事件。数据库窗口 599 秒。Token 在事务中联查授权和会话 |
| e/码摘要/事件 | 经协议验证的重用置 revoked 并写 reuse，提交成功仍返回 false。无效证明不能触发撤权 |
| f/会话引用、logout/会话引用 | RevokeSession 原子阻断和记录退出，重复调用无额外效果。无需扫描全部 Grant，读取与发布都检查屏障 |

Code 只用于恢复请求，不能代替 Token 判定。时间来自应用进程，部署需时钟同步。授权码与令牌只存摘要。快照 v1 仅持久化自有字段，包含主体、时间、scope、允许的请求字段、issuer 和 audience。只在进程内重建 Fosite 请求。未实现生产级加密、清理器和版本升级，不能将原始 KV 数据写日志。

### 6.3 三个参考实现

Memory 通过 memory.New() 构造。使用可取消的独占锁与事务私有映射，复制读写字节，提交时替换映射，回滚时丢弃。事务开始复制全部键，适合测试和小型示例。进程退出即丢失数据。

PostgreSQL 使用 authxly_kv(k text primary key,v bytea not null)。Read Committed 事务首先获取固定的事务级 advisory lock。适配器内所有写操作共用一条串行通道，包括依赖一致快照的 Token 查询。普通 Get 使用单条读取。外部绕开锁直接写表将破坏保证。该选择优先验证语义，锁会限制同一数据库上的吞吐，尚无性能承诺。

bbolt 使用本地文件和单写事务，复制读写字节，需由宿主关闭数据库。等待写锁期间不能立即取消，拿锁后重查上下文。仅验证单进程，不可用于多个节点各持独立副本的统一撤销。Redis、MongoDB、MySQL、SQLite 尚未实现。新适配器先以隔离库运行 storetest.Run(t, store)，再补做后端专属故障验证。

### 6.4 迁移限制

v0.1.4 的 ax_* 关系表与新 KV 不兼容，没有自动迁移。使用独立空库验证，切换前停止旧签发，处理在途授权和撤权，必要时重新登录授权。保留旧审计记录。不要在旧库运行测试脚本。测试用 SQL 视图仅用于保留原断言，正式后端不依赖视图。

## 7. 运行默认值与密钥

| 配置 | 首版默认值 | 约束 |
|---|---|---|
| InteractionPath | `/interaction` | 同源固定路径，不带查询和 fragment |
| InteractionTTL | 10 分钟 | 包含登录和同意，总时长不滑动 |
| CodeTTL | 60 秒 | 一次性，禁止延长 |
| AccessTTL | 10 分钟 | 不超过 Grant 和可知的会话剩余时间 |
| IDTokenTTL | 5 分钟 | 仅作身份断言，不能用其到期时间代替 OP 会话 |
| ClockSkew | 30 秒 | 仅用于跨主机声明校验，不能放宽本地 code 或撤销检查 |
| JWKS 缓存 | 5 分钟 | ETag、条件请求；RP 对未知 kid 限频刷新 |
| 表单上限 | 16 KiB | 超限 413；公网上游同样限制 URI 与 Header |

M1 Grant 到期为批准时刻加 CodeTTL 与 AccessTTL 之和，提前撤销优先。实际 `expires_in` 以签发时剩余有效时间计算。配置要求 TTL 均大于零、时钟偏差非负且小于 IDTokenTTL，拒绝时长相加溢出。

密钥由宿主 KMS 或受控密钥服务提供。发布顺序为先公开新公钥，等待至少一个缓存窗口，再切换签发 kid。停止旧签发后至少保留旧公钥至最后一枚旧令牌过期并覆盖时钟偏差与缓存窗口；M1 在 Grant 记录中保留已签发 ID Token 的不可逆摘要到退出提示窗口结束，用于绑定原会话；支持延后退出提示时还要覆盖允许的提示窗口。kid 不复用，禁止输出私钥与对称材料。若签发密钥不在当前公开集合、算法不匹配或签名服务不可用，则禁止签发。紧急轮换需独立执行客户端缓存失效和相关授权处置。

## 8. 错误与安全基线

| 场景 | 返回约定 |
|---|---|
| 未知客户端、未验证回调、重复回调参数 | 本地 400，禁止 Location |
| 已验证回调且请求无效 | 303 携带适用的 invalid_request、invalid_scope、unsupported_response_type；仅回显唯一有效 state |
| 未认证且要求静默 | login_required；不可静默取得同意则 consent_required |
| 用户拒绝或明确策略拒绝 | access_denied；拒绝不记录为系统故障 |
| Basic 客户端认证失败 | 401 invalid_client，带匹配的 WWW-Authenticate |
| 兑换失败、绑定不符或过期 | 400 invalid_grant；不暴露哪个字段不匹配 |
| 未支持的 grant | 400 unsupported_grant_type |
| UserInfo 无凭据 / 令牌无效 | 401 Bearer challenge；无凭据不附多余错误，失效时 invalid_token |
| UserInfo 缺 scope | 403 insufficient_scope |
| 依赖故障 | 已验证的授权回调可返回 temporarily_unavailable；后端端点 503，返回最小故障信息，禁止放行 |

- OP Cookie 由宿主管理，使用 Secure、HttpOnly、host-only、合适的 SameSite；顶层 GET 回跳可用 Lax。独立交互 Cookie 使用 `__Host-` 前缀、Path=/，不含身份与凭证。禁止把 OAuth Token 放进 localStorage。
- 授权和交互页面不缓存，配置禁止嵌入的 CSP、Referrer-Policy: no-referrer；回调完成立即跳转到不含 code 的业务地址。默认不开放跨域凭据请求。
- 反向代理只信任显式配置的来源；issuer 必须与外部看到的地址完全相同。上游和应用日志均禁止记录完整查询串、Cookie、Authorization、code、verifier、nonce、state、密钥和原始令牌。
- 请求速率由网关与宿主联合控制，认证失败统一响应。客户端 secret 由宿主使用成熟凭据验证库或密钥服务保护，支持有限重叠轮换。退出地址、客户端显示信息和策略配置的变更必须留痕。
- 签名算法和密钥用途固定。OIDC、OAuth、宿主登录三种凭证使用独立校验入口。业务资源不得只依据前端菜单、ID Token 或用户自报的租户作出决定。
- 所有端口传播 context 取消和截止时间；依赖超时不自动重放有状态操作。数据库失败、密钥失败和策略不确定均拒绝签发。时间以同步的服务器时钟为准。

## 9. 与 Hurry IAM 的产品合同

| 中心 | 页面与关键操作 | 真正执行方 |
|---|---|---|
| 工作台 | 显示授权成功率、兑换错误、退出待处理、密钥到期 | 宿主指标聚合 |
| 身份 | 停用前预览关联应用与授权数；停用后展示撤权结果 | 身份源 + RevokeSubject |
| 认证 | 当前会话、认证时间、关联 RP、退出当前设备 | Authnly / 宿主 + RevokeSession |
| 授权 | 角色与业务策略、应用 scope、用户同意分栏，支持解释 | Policy + Grant 只读投影 |
| 应用 | 客户端登记、回调校验、受众、密钥轮换、授权明细 | Clients + KeySet + RevokeClient |
| 租户 | 固定 issuer 映射、域名状态、资源归属 | 宿主装配层 |
| 安全 | 按 request_id 串联批准、兑换、撤销、退出事件 | 事件投影与审计系统 |
| 系统 | 协议配置只读预览、发现地址、依赖健康度 | 已生效配置快照 |

**交互要求**

- 新建应用分为基本资料、回调与受众、申请范围、发布确认。提交前显示最终回调和差异。凭据仅创建时展示一次，后续只允许轮换。测试连接产生独立事务，使用测试用户。
- 修改回调、收窄 scope、切换受众时递增 Revision，展示影响数量。M1 保守处理，旧版本授权一律失效；只改展示名称可不增加安全修订号。
- 撤权确认展示机构、成员、应用、影响范围和无法立即清除的 RP 会话。按 Grant ID 操作，支持幂等重试。批量任务逐项返回成功、已完成、失败和可重试原因。
- 审计列表默认只显示脱敏标识。授权详情记录用户同意集合、政策结果、客户端版本和当前有效性。角色变更不等于用户同意。状态无法确认时显示“待核实”。
- 管理查询走事件投影或受控只读仓储，实时撤权走 Provider。浏览器演示数据不得显示为实际部署状态。

## 10. 可观测性与运维

标准事件：`interaction.started`、`grant.approved`、`grant.denied`、`code.exchanged`、`code.reused`、`token.revoked`、`grant.revoked`、`session.logout_pending`、`session.ended`、`client.disabled`。宿主负责身份源和客户端事件，协议事件与对应状态同事务。请求未进入事务的失败写宿主结构化日志。

建议指标：`authxly_requests_total{endpoint,result}`、`authxly_request_duration_seconds{endpoint}`、`authxly_grant_revocations_total{kind}`、`authxly_outbox_oldest_seconds`、`authxly_logout_pending`。禁止用 subject、Token、request_id 作指标标签。生产阈值用实测基线确定，不承诺未经测试的吞吐量。

- 存活探针只检查进程。就绪探针检查存储迁移版本、配置和当前签名密钥可用性。探针不得产生真实授权。
- 数据库迁移按扩展、兼容读写、收缩三步发布。回滚先停止新功能签发，保留撤销屏障与仍需验证的旧公钥。不得通过恢复旧数据库快照复活授权；恢复后先隔离旧凭证并核对撤销水位。
- 生产禁止 Memory 后端。双实例共用数据库与一致的键集。事件消费者故障不得使已撤销凭证恢复生效。

## 11. 自动化验收矩阵

每个案例均需可重复执行，隔离数据库与真实外部账号。涉及协议有效性的用例需使用独立客户端实现验证，不能只由自身签发再自行验证。

| ID | 场景 | 必须断言 |
|---|---|---|
| A01 | A 完成 OIDC code 流程 | 回调含 code/state/iss，验证 ID Token，UserInfo sub 一致 |
| A02 | 纯 OAuth case.read | 无 ID Token，身份声明端点拒绝 |
| A03 | A 后访问 B | 只登录一次，两个同意、两个 Grant、两个 audience |
| A04 | 同一浏览器双标签交互 | 两个事务独立完成，不互换应用或主体 |
| A05 | 强制登录或 max_age=0 | 旧会话无法满足；完成新认证后可继续 |
| A06 | prompt=none | 绝不展示页面，按缺失条件返回适当错误 |
| A07 | 用户取消 | 返回 access_denied，未生成 Grant 或 code |
| A08 | 未登记回调或重复参数 | 无不受信重定向，数据库无授权副作用 |
| A09 | 客户端版本在确认前变化 | 原事务失效，重新申请 |
| A10 | 策略只允许部分范围 | 不能扩大原始申请；未获允许不签发 |
| A11 | 认证、策略或密钥依赖不可用 | 不放行，外部错误脱敏 |
| A12 | 同一 code 并发兑换，至少两个服务实例 | 仅一次签发，重用后的 Grant 撤销成功 |
| A13 | 事务提交失败或响应丢失 | 前者无凭证，后者不重复签发 |
| A14 | 撤权与签发并发 | 撤权成功后旧授权不能通过内省 |
| A15 | 错误资源服务查询 | 不泄露其他受众的令牌信息 |
| A16 | 用户撤销 A，继续访问 B | A inactive，B 不受影响 |
| A17 | 退出当前会话 | 相关 Grant 失效，其他设备不受影响 |
| A18 | 宿主 End 超时 | 保留屏障与待处理记录，重试不误退新会话 |
| A19 | 禁用后恢复账号 | 旧 Grant 不复活 |
| A20 | 跨租户同一内部用户编号 | 会话、授权、密钥和内省相互隔离 |
| A21 | 正常密钥轮换 | 新旧有效 ID Token 在过渡期均可验证 |
| A22 | 元数据契约 | 所有声明端点可访问，不宣告未实现的 grant |
| A23 | 日志与追踪采样 | 无原始凭据、授权码或敏感查询参数 |
| A24 | 事件消费者重启 | 重复事件只处理一次，未投递项可恢复 |
| A25 | 浏览器登录、同意和退出表单 | 缺少绑定或 CSRF 时无状态变更 |
| A26 | 测试时钟抵达过期边界 | now 等于 expires_at 即失效 |

存储后端必须共用一套契约测试，至少覆盖回滚、命名空间隔离、CAS 冲突、幂等、清理与并发。执行 `go test ./...`、`go test -race ./...`、`go vet ./...`；另跑双进程 PostgreSQL 集成测试、真实浏览器 A/B 登录、OpenID Foundation 适用的 OP 一致性测试。记录依赖锁定版本、失败项和豁免依据。未获认证不得使用认证标志。

## 12. 长期路线、接口预留和发布门槛

### 12.1 每次开工先读这一页

**目标**　打造面向 Go 的通用、可组合、可扩展的 OAuth2、OpenID Connect 与 SSO 协议库（详见 §12.6）。围绕 **Provider（AS / OP）**、**Client（RP / OAuth2 Client）** 与 **Resource（RS / 资源保护）** 三类可独立组合的能力，让任意 Go 应用能自由选择协议引擎、宿主身份与策略、事务存储，直接提供或消费身份协议服务；用户只改一个行为时，只写一个包装方法。

**当前位置**　P0（M1.1–M1.7.1 发布候选基线，详见 `docs/RELEASE_CANDIDATE.md` 与 `./verify.sh`）、P1（M2.1–M2.5：机器调用、刷新令牌轮换与族撤销、公共客户端、长期同意、OIDC Back-Channel Logout 1.0）以及 P2 M3–M7（`contrib/oidcclient`、`resource/`、动态 `KeySet` + `ClaimsSource`、动态 `LookupClient` + `ClientAuthenticator`、公开零依赖 `providertest/` 契约套件 + `scripts/ablation.py` 消融脚本 + `examples/multi_issuer.go`）均已实现。后续仅按 §12.3 的真实业务触发条件按需推进协议扩展。编号表示建议顺序，不代表已发布版本或承诺日期。§1、§14–17 记录已验证事实，§11 是验收目标，本节决定后续优先级。历史接口预览见 §12.5。

**三条不可破坏的约束**

1. 通用能力开箱即用，个性能力包装扩展。`Provider = OAuth2Provider + OIDCProvider` 保持冻结（2 + 3 个方法），`Store` 与 `Tx` 的事务 KV 契约保持不变；`http.Handler` 负责挂载，`Decorator` 增强单项操作，`Middleware` 包裹完整入口。根模块（`github.com/apus-run/authxly`）始终保持零外部依赖。
2. 职责边界清晰：Authnly 负责身份与会话，Authzly 负责策略判断，Authxly 负责协议、授权状态、客户端/资源侧保护与声明映射，Gala 负责框架与基础设施接入（`storage/db`、`storage/rdb`），Hurry IAM 或宿主持有组织、租户、管理面、登录 UI、运维与审计查询。业务 API 自行判断对象级资源权限。SSO 由可信中央会话、协议与 RP 本地会话组合完成。
3. 只在确有使用点时导出接口。先复用原生引擎，再尝试包装、函数适配、消费方小接口。两个独立实现需要相同语义且有契约测试，再考虑提到 Core。不得用空实现、空成功、默认放行、空占位包或全局注册掩盖能力缺失。

### 12.2 P0 实施卡片

| 顺序与状态 | 先决条件与交付 | API 落点与必须通过的验收 |
|---|---|---|
| M1.1 已有基线 | 双引擎 code + S256、OIDC、同意拒绝、分批回收、公钥重叠发布 | 沿用 §1.7，历史索引迁移、集群切换另见 M1.6 |
| M1.2 已实现单枚令牌 | 先证明两个引擎能从外部令牌找到内部授权，再开放资源内省、客户端撤销 | OptionalRoutes、内部 tokenState，A02、A14–16、A22。撤销单枚不误伤同一用户的 B 应用 |
| M1.3 已实现管理视图 · 主体与客户端生命周期 | 依赖 M1.2。动态客户端视图、授权撤销、禁用与恢复、租户隔离 | Ledger.LookupClient、SaveClient 与撤销方法，A08–10、A16、A19–20。旧授权不能因恢复账号而复活 |
| M1.4 已实现 · SSO 与退出 | 依赖 M1.3。真实两个 RP、中央会话、重新认证、静默登录、当前会话退出 | BeginLogin、EndSession、Logout，A03–06、A17–18、A25。End 超时保留拒绝标志，不影响新会话 |
| M1.5 已实现 · 宿主集成 | 提取 Authnly、Authzly 适配，完善资料与安全同意/登录/退出 UI 示例，统一拒绝和错误响应 | `ReadProfile`、`contrib/authnly`、`contrib/authzly`、`examples/hostui.go`，A01、A07、A10–11、A25 |
| M1.6 已实现 · 故障与运维 | 依赖 M1.2–5。事务性 outbox、提交核查、时钟边界、孤立标志回收、AES-256-GCM 快照保护、只读就绪探针 | `Event`/`Deliver`/`DeliverEvents`/`OutboxOldest`/`Committed`/`ProtectStore`/`Ready`/`ReadyHandler`，A13、A23–24、A26 |
| M1.7 已实现 · 发布候选 | 汇总 §11 全部用例及依赖评审、部署迁移、回退和互操作报告，补齐 `./verify.sh` 与 Fosite discovery 元数据字段 | `docs/RELEASE_CANDIDATE.md`、`verify.sh`、`README.md`，A01–A26 全量映射与双引擎支持矩阵 |

#### M1.2 原设计与验收约束 · 实际 API 见 §1.8

1. **先写红灯测试。** 同一用户给 A、B 两个客户端分别授权。正确资源内省 A 返回 active，错误资源只得到 inactive。B 尝试撤销 A 不产生状态变化。A 重复撤销自身令牌后始终 inactive，B 不受影响。覆盖撤销与 UserInfo 并发，跨实例提交后可见。
2. **适配内部引用。** Fosite 沿用外部不透明令牌摘要。ZITADEL 沿用原生令牌解析得到的内部 ID 再定位 Ledger。不能假定两者对同一个 Bearer 做相同摘要即可命中。若原生解析不可复用，先验证引擎扩展钩子，禁止自行复制解密、签名或客户端认证。未验证时保持该功能关闭。
3. **先做可信读取，再做状态变更。** 在令牌记录里保留独立失效状态。内省与 UserInfo 共享有效性检查，返回 active 前复核主体、会话、客户端版本、Policy、受众与到期时间。撤销在同一 Tx 内验证归属、写状态和事件。单枚撤销不等于 Grant 撤销，也不等于中央退出。
4. **最后接路由。** 每个端点只允许一个处理器。引擎已有路由时接原生存储钩子或显式替换，先验证实际请求路径与发现文档一致。通用框架不得预读请求体导致原生校验失效。

| 请求 | 可信调用方 | 成功或无效目标 | 错误与约束 |
|---|---|---|---|
| POST /introspect | 独立认证的资源服务 | 有效按 §4.3 最小披露，无效只返回 active=false | 未认证拒绝，依赖故障 503，资源端拒绝访问，不把故障当作永久 inactive |
| POST /revoke | 客户端本人 | 自有令牌失效。不存在、已撤销、属于其他客户端均 200 空响应 | 未认证拒绝，存储失败不得伪报成功。禁止记录原始 token |
| GET /logout | 浏览器 | 展示确认页 | GET 无副作用，校验 RP 和已登记回调 |
| POST /logout | 绑定当前会话的浏览器 | 确认后先撤会话授权，再调用 EndSession，取消不变 | CSRF、精确会话与回调校验。部分失败可见并可幂等重试 |

#### 状态与失败语义

| 对象 | 状态转换 | 不变量 |
|---|---|---|
| 交互 | 待确认 → 同意、拒绝或过期 | 同意和拒绝只有一个决定生效。ZITADEL 同意后仍有原生回调步骤 |
| 授权码 | 已签发 → 已消费或过期 | PKCE 失败不消费。重复有效兑换按现有 Ledger 处置 |
| Access Token | 有效 → 单枚撤销、上级失效或过期 | 有效性由在线读取决定，物理清理不决定授权 |
| 主体与客户端 | 启用 → 禁用 → 新版本启用 | 使用不可回退的版本或授权代际，禁用前签发的旧授权不能复活 |
| 退出 | 已确认 → 授权阻断 → 宿主会话结束 → RP 通知 | 记录失败阶段与原 SessionRef。M1 不保证清除所有 RP 本地会话 |
| 事务 | 未提交、确认提交、确认回滚、结果未知 | 仅确认提交后输出成功。结果未知时拒绝重签，依据持久化操作引用查证，不能对含外部副作用的回调自动重试 |

### 12.3 P1 与 P2 的设计边界

纯机器授权使用 `fosite.NewService`。浏览器和混合模式使用 `fosite.New`。两者共享客户端解析、令牌分派与机器授权策略。保持现有 `Dependencies` 字段集合，新增能力先通过函数组合或包装实现。

已有 HTTP 中间件按端点复用时，使用 `EndpointMiddleware{Token: limit}.Decorate`。只有需要改变协议方法本身时才手写 `Decorator`。需要覆盖登录、同意、回调或可选端点时，在完整处理器外层使用 `Wrap`。三者均按实例装配。

| 优先级 | 触发条件 | 预留入口 | 最小交付和克制点 |
|---|---|---|---|
| P1 M2.1 已实现 · 机器调用 | 第一对生产服务确定 | `ServiceIdentity` + `AllowService` + `Token`/`Introspect`/`Revoke` | `client_credentials` 只发服务主体不透明 Access Token，拒绝身份 scope（`openid`/`profile`/`email`），绑定 `ClientView` 版本与受众，不伪造用户、登录会话或 ID Token；未配置 `AllowService` 时发现文档不宣告该 grant |
| P1 M2.2 已实现 · 持续访问 | 需要长会话或离线任务 | `RefreshConfig` + `Token`/`Revoke`/`Introspect` | `refresh_token` 独立 family 与单次轮换，旧凭证重用（含并发重用）原子撤销整族；区分在线与 `offline_access`（`POST /approve` 强制显式 `offline_access=approve` 单独同意），通过 `OfflineSurvivesLogout` 明确中央退出后的存续规则并始终复核 `Policy` 与主体/客户端版本；未配置 `Refresh` 时发现文档不宣告该 grant |
| P1 M2.3 已实现 · 公共客户端 | 首个移动端、桌面端或 SPA | `ClientView.Public` + `ValidRedirectURI`/`MatchRedirectURI` + `fosite.Client.Public` | 无内置 secret（禁止为公共客户端配置 secret 或调用 `client_credentials`），强制 S256 PKCE，按 RFC 8252 支持 HTTPS SPA、IP 回环（含未定端口临时端口匹配）与反向域名私有 Scheme；仅存在公共客户端时于发现文档宣告 `none` 认证方式，支持无 secret 自有令牌撤销 |
| P1 M2.4 已实现 · 长期同意 | 反复确认产生真实问题 | `ConsentStore` + `Dependencies.Consents` + `Ledger.ConsentStore()` | 只复用未过期且覆盖当前申请范围、绑定当前主体与客户端版本的授权；扩权、`prompt=consent`、版本变化或撤回后重新确认；`prompt=none` 命中有效长期同意时静默换码，否则返回 `consent_required` |
| P1 M2.5 已实现 · RP 联动退出 | 首个需要清理本地会话的 RP | `LogoutJob` + `NotifyLogout` + `Ledger.DeliverLogoutJobs` + `SessionID` + `DeliverBackChannelHTTP` + `fosite.Provider.NotifyLogout` | 实现 OIDC Back-Channel Logout 1.0：按 `(issuer, clientID, sessionRef)` 生成 pairwise `sid` 并写入 ID Token；退出时同事务为所有参与 RP 入队 `LogoutJob`，投递采用非队头阻塞重试（失败保留原 `EventID`/`jti` 移至队尾）并发射 `backchannel_logout.sent`/`failed` 事件；仅在 `EndSession != nil` 且存在已登记 `BackChannelLogoutURI` 的客户端时于发现文档宣告支持。Front-Channel 单独评估 |
| P1 存储收敛（已落地） | 统一非内存事务存储 | `storage/memory`、`storage/db`（`gala/components/db`）、`storage/rdb`（`gala/components/rdb`） | 统一复用 `Store` 与 `Tx`。关系型（Postgres/MySQL/SQLite）与 Redis 均收敛于 Gala 基础设施，不拆分为多个独立驱动包 |
| P2 M3 已实现 · 上游身份（Client / RP） | 两个宿主需要外部身份源 | `contrib/oidcclient`（`Client`、`StartLogin`、`CompleteCallback`、`BeginLogin`、`AccountLinker`、`StoreLinker`） | 独立可选 RP 模块，使用独立浏览器 Cookie（`__Host-ax_up_bind`）与独立命名空间，与 OP 严格分离；强制 S256 PKCE、`nonce`、非对称签名白名单、RFC 9207 `iss`、可选 UserInfo `sub` 一致性与 `auth_time` 校验；严格按 `(Issuer, Subject)` 显式绑定本地主体，绝不按同邮箱自动合并 |
| P2 M4 已实现 · Resource Server 保护（`resource/`） | 首个需要保护业务 API 的资源服务 | 根模块 `resource/`（`ExtractBearer`、`Introspector`、`Middleware`、`RequireScopes`、`Principal`） | 保持根模块零外部依赖；覆盖 RFC 6750 仅 Header Bearer 提取、RFC 7662 在线内省客户端（禁止跟随重定向、64 KiB 响应上限、URL 编码 Basic、单/数组 `aud`、`iss`、`exp`/`nbf` A26 精确边界与非 `Bearer` 拒绝）、`Middleware` 与 `RequireScopes` 路由守卫、以及 `503` fail-closed（`Cache-Control: no-store`）；已纳入 `contract_test.go` 零依赖与公开 API 类型图门禁 |
| P2 M5 已实现 · 动态密钥与通用声明扩展 | KMS/HSM 零重启轮换或自定义业务声明需求 | `keys.go`（`SigningKey`、`PublicKey`、`KeySet`、`ResolveSigningKey`、`ResolvePublicKeys`、`RotatingKeySet`、`SupportedAlgorithms`）+ `claims.go`（`ClaimsTarget`、`ClaimsRequest`、`ClaimsSource`、`ClaimsSourceFunc`、`ChainClaims`、`SanitizeClaims`、`IsReservedClaim`、`ReservedClaims`）+ `Dependencies.KeySet`/`ClaimsSource` | 支持 `RS256`/`ES256`/`EdDSA` 与任意 `crypto.Signer`（KMS/HSM），通过 `PrePublish`→`Switch`→`Retire` 三阶段实现零重启原子快照轮换，强制校验 SPEC §7 活跃签发密钥必在公开 JWKS 且算法/公钥一致；`ClaimsSource` 内建 19 字段 OIDC/OAuth2 保留声明守卫，禁止覆盖协议保留字段；已接入 `contrib/fosite`（发现/JWKS/ID Token/UserInfo/id_token_hint/Back-Channel Logout）与 `contrib/zitadel`（`WithKeySet` 与 `SetUserinfoFromScopes`） |
| P2 M6 已实现 · 动态客户端凭据解耦 | 在线增删客户端与凭据轮换需求 | `LookupClient`、`ClientAuthenticator`、`ClientSecret`、`HashClientSecret`/`VerifyClientSecret`/`VerifyClientSecrets`、`Ledger.SaveClientSecrets`/`VerifyClientSecret`、`Dependencies.LookupClient`/`AuthenticateClient` | 将 `ClientView` 视图元数据与机密凭据解耦（`csec/<clientID>` 独立存储），不暴露明文 secret，支持零依赖加盐 HMAC-SHA256 重叠轮换与 A26 精确过期边界；已接入 `contrib/fosite` 与 `contrib/zitadel`，不在 Core 建设应用管理后台或强制 RFC 7591 |
| P2 M7 已实现 · 公开契约测试与安全防线消融 | 第三方自定义 Provider / 长期安全回归保障 | 根模块零依赖 `providertest/`（`Run`、`RunProviderContract`、`Harness`、`ClientConfig`、`GeneratePKCE`）、`scripts/ablation.py`（8 项核心防线消融全部 KILLED）、`examples/multi_issuer.go` | 沉淀跨引擎一致的协议契约与安全回归测试套件，纳入 `contract_test.go` 零依赖与公开 API 类型门禁及 `api-snapshot.sh`；`contrib/fosite` 已落实延迟提交（deferred commit）与 RFC 8252 §8.6 原生公共客户端禁止静默同意 |
| P2 协议扩展 · RFC 8628 设备授权（已实现） | CLI / TV / IoT 等输入受限设备登录场景 | `device.go`（`GrantTypeDeviceCode`、`DeviceConfig`、`DeviceStatus`、`DeviceState`、`DevicePollResult`、`GenerateUserCode`/`NormalizeUserCode`、`Ledger.BeginDevice`/`LookupDeviceByUserCode`/`ApproveDevice`/`DenyDevice`/`PollDevice`）+ `Dependencies.Device` + `contrib/fosite`（`POST /device/authorize` 与 `POST /token`） | 根模块零外部依赖，复用冻结 `Token` 端点与标准 `g/`/`t/` 令牌生命周期（兼容内省/撤销/会话阻断），强制客户端归属、A26 精确过期边界与 RFC 8628 §3.5 `slow_down`（+5s 步进）限频；未配置 `Device` 时不挂载端点且发现文档不宣告 |
| P2 协议扩展 · RFC 8693 令牌交换（已实现） | 微服务委托 / 跨受众令牌缩权交换场景 | `exchange.go`（`GrantTypeTokenExchange`、`TokenTypeAccessToken` 等 URN、`TokenExchangeRequest`/`TokenExchangeDecision`/`AllowExchange`/`ExchangeConfig`、`Dependencies.Exchange`/`AuthorizeExchange`、`Ledger.PublishExchange`）+ `contrib/fosite` `POST /token` | 根模块零外部依赖，仅允许机密客户端，强制宿主 `AllowExchange` 策略授权、禁止超出 `RequestedScopes` 扩权、禁止无源 `openid` 凭空签发 `openid`、可选 `actor_token` 委托开关；落库复用标准 `g/`/`t/` 绑定并自动受会话/主体/客户端撤销约束 |
| P2 协议扩展 · RFC 9126 PAR（已实现） | 避免浏览器地址栏暴露敏感授权参数 / FAPI 前置 | `par.go`（`PARRequestURIPrefix`、`PARConfig`、`Ledger.PushAuthRequest`/`ConsumeAuthRequest`）+ `Dependencies.PAR` + `contrib/fosite`（`POST /par` 与 `GET /authorize`） | 根模块零外部依赖，强制 60s 默认（上限 10m）短有效期、客户端归属绑定、一次性原子消费与 A26 精确过期边界；支持 `RequirePAR` 强制拒绝明文 `/authorize` 请求 |
| P2 协议扩展 · RFC 9449 证明校验（部分支持） | 令牌端点证明和防重放 | `Dependencies.DPoP`、`VerifyDPoPProof`、`Ledger.ConsumeDPoP` | 仅在 `POST /token` 校验。仍签发 Bearer，未实现访问和刷新令牌密钥绑定及资源端持有证明校验。发现文档省略 DPoP 元数据 |
| P2 协议扩展 · RFC 9101 JAR（已实现） | 高安全金融/政务签名授权请求（FAPI PAR+JAR） | `jar.go`（`ClientKeyLookup`、`JARConfig`、`JARVerifyInput`、`VerifyRequestObject`）+ `Dependencies.JAR` + `contrib/fosite`（发现文档、`GET /authorize` 与 `POST /par`） | 根模块纯标准库实现，仅放行非对称算法（`ES256`/`EdDSA`/`RS256`，拒绝 `alg=none` 与对称签名），强制 `iss == client_id`、`aud == issuer`、A26 精确 `exp` 边界、有效期上限与禁止嵌套 `request`/`request_uri`；支持 `RequireJAR` 与 PAR+JAR 联动 |
| P2 企业兼容 | 已签约应用明确要求 | SAML、CAS 独立子模块 | 独立元数据、票据或断言验证。不要给 `Provider` 增加兼容方法 |
| 平台边界 | 目录同步、企业治理或应用管理 | Hurry IAM 或独立连接器 | LDAP、SCIM、组织、账号合并、审批、管理 UI、动态注册治理不进入协议 Core |

### 12.4 防止过度设计的决策清单

- **冻结不变项（不可退让）**：
  1. `Provider`、`OAuth2Provider`、`OIDCProvider` 签名永久冻结；不新增 `LogoutProvider`、`RevocationProvider`、`IntrospectionProvider`、`SessionProvider`、`ClaimsProvider`、`DeviceProvider`、`SSOProvider`、`NativeProvider` 或 `StoreProvider`。
  2. `Store` 与 `Tx` 保持不变。存储实现集中在 `storage/memory`、`storage/db` 和 `storage/rdb`，各自验证同一事务契约。
  3. 根模块（`github.com/apus-run/authxly`）始终保持零外部依赖；Fosite、ZITADEL、OIDC 客户端、Authnly/Authzly 与数据库驱动均以独立子模块接入。
- **职责与抽象克制**：
  - 直接挂载能用吗？默认路径不得要求空包装器。替换一个方法是否只写一个覆盖？是否经外层分派而保留原生校验？
  - 属于 HTTP 共性、协议操作、宿主策略、存储还是业务 UI？只放到最接近责任的一层。多租户、计费、案件授权、风控字段不得进入通用令牌模型。
  - **明确不做的事**：不建设用户管理、密码认证、MFA/Passkey、RBAC/ABAC 权限引擎、组织与部门管理、审批流/工作流引擎、完整 Event Sourcing、通用 ORM、任务中心、消息队列、全局 Provider 工厂、通用插件生命周期、强制 Web 框架绑定，也不自建底层 JWT/加密算法。
- **验证与进度纪律**：
  - 新功能失败会影响谁？先写拒绝、超时、并发、重放、重启和回滚测试。禁止记录密钥、原始凭证、令牌和完整授权表单。
  - 每次结束只更新权威进度（§12.3 与 §14）。记录实现路径、可复跑命令、实际证据、遗留问题和下一张卡。未完成的项目保留待办，不因文档预览标为已实现。

**下一轮可直接使用的任务说明**

> 读取 Authxly SPEC.md §1.6、§12.1、§12.3、§12.4、§12.6。只推进 §12.3 选定的一项演进任务。保持三个冻结 Provider 接口、`Store`/`Tx` 与根模块零外部依赖不变；先写红灯测试与安全边界断言，再完成最小实现。已知限制明确列出，发现问题直接修复。运行 `./verify.sh`（或受限环境先跑 `./verify.sh --root-only` 并注明宿主机全量复跑命令），报告结果并更新 §12.3 与 §14，不要顺手实现下一项。

### 12.5 接口预览 · 未发布

M1.3 以 §1.9 为准，LookupClient 直接使用方法值，ledgerChanges 不作为公共接口。M1.2 已收敛到 ResourceAuth 和两个 Ledger 方法。以下 R1 文件保留原设计讨论记录，不要直接复制 OptionalRoutes 或内部 tokenState 到 Core。

下列内容与 Authxly-API-Preview.go 同源，是独立候选声明。只验证 Go 类型与语法，不代表端点可用。OptionalRoutes 是应用装配示意，已有端点直接复用。tokenState 与 ledgerChanges 仅为方法集讨论，优先用现有具体类型，无需公开。所有参数中的调用者身份必须来自可信认证上下文。布尔值表示存在性或有效性，error 表示系统失败。登录与退出依赖精确会话。耗时回调尊重 context 取消，禁止重复提交外部副作用。


```go
// Package preview 是 Authxly 的候选契约草案，不属于当前 SDK。
// 各阶段只提取实际需要的声明。每个实例绑定一个 issuer 和租户。
// 此文件不提供协议实现，不包含或修改三个已冻结接口。
package preview

import (
	"context"
	"net/http"
	"time"
)

// M1.2 可选 HTTP 入口。由适配器提供完整的认证、参数解析和协议响应。
// 既有引擎若已注册该路径，只保留一个处理器。未启用时不注册、不发布元数据。
type OptionalRoutes struct {
	Introspect http.Handler // POST /introspect
	Revoke     http.Handler // POST /revoke
	Logout     http.Handler // M1.4 GET 确认，POST 验证后执行
}

// M1.2 仅在适配器内部使用。身份来自已认证的调用者，不能从表单直接构造。
// TokenKey 为适配器生成的内部不透明引用，不接受外部摘要代替 Bearer。
type AccessRecord struct {
	Subject, ClientID, Audience, GrantRef, SessionRef string
	Scopes                                            []string
	ExpiresAt                                         time.Time
}
type tokenState interface {
	// 查无记录或失效返回零值、false、nil。调用方仍需复核会话和策略。
	Lookup(ctx context.Context, tokenKey, audience string) (AccessRecord, bool, error)
	// 条件更新，仅撤销属于 clientID 的令牌。不存在、归属不符或已经撤销均无操作。
	Revoke(ctx context.Context, tokenKey, clientID string) error
}

// M1.3 可信宿主操作。作为现有 Ledger 的候选方法集，不要求业务方再实现接口。
// 已有 RevokeSession 维持原签名。不可复用主体和授权引用。
type ledgerChanges interface {
	RevokeGrant(ctx context.Context, grantRef string) error
	RevokeSubject(ctx context.Context, subject string) error
}

// M1.3 可选适配器配置。客户端认证仍由引擎负责，禁止暴露 secret。
type ClientView struct {
	ID, Revision                                        string
	Enabled                                             bool
	RedirectURIs, LogoutRedirectURIs, Scopes, Audiences []string
}
type LookupClient func(ctx context.Context, id string) (ClientView, bool, error)

// M1.4 登录与重新认证。只传一次性内部引用，不接受任意 returnURL。
type LoginRequest struct {
	InteractionID, ClientID string
	Force                   bool
	MaxAge                  *time.Duration // nil 未指定，0 必须重新认证
}
type BeginLogin func(http.ResponseWriter, *http.Request, LoginRequest)
type EndSession func(ctx context.Context, sessionRef string) error

// M1.5 仅在宿主需要独立同意页面时提取。交互引用由协议层生成。
// 实际合入时 Inspect 复用 authxly.Consent，此处不复制现有结构。
type Decision uint8

const (
	Approve Decision = iota + 1 // 零值非法
	Deny
)

type DecisionInput struct {
	InteractionID, CSRF string
	Choice              Decision
}

// 交互页面交给协议端点处理。使用者通过已有 Consent 渲染。
// 下面的回调仅用于声明扩展，禁止替换协议保留字段。
type Profile struct {
	Name, Email   string
	EmailVerified *bool // nil 表示未知
}
type ReadProfile func(ctx context.Context, subject, clientID string, grantedScopes []string) (Profile, error)

// M1.6 事件消费端口。投递由宿主驱动，事件不携带令牌、原始表单和密钥。
type Event struct {
	ID, Issuer, Kind, Reference string
	OccurredAt                  time.Time
}
type Deliver func(context.Context, Event) error

// M2 候选能力，按真实需求独立启用。不要新增到 Provider。
// refresh_token 与 client_credentials 同走已有 Token，由协议引擎分派。
type ServiceIdentity struct {
	ClientID, Audience string
	Scopes             []string
}
type AllowService func(context.Context, ServiceIdentity) (bool, error)
type ConsentKey struct{ Subject, ClientID, ClientRevision, Audience string }
type RememberedConsent struct {
	Scopes    []string
	ExpiresAt time.Time
}
type ConsentStore interface {
	Find(context.Context, ConsentKey) (RememberedConsent, bool, error)
	Save(context.Context, ConsentKey, RememberedConsent) error
	Delete(context.Context, ConsentKey) error
}

// 通知作业只持有引用。目标地址由可信注册表查找，签名和协议由适配器负责。
type LogoutJob struct{ EventID, ClientID, SessionRef string }
type NotifyLogout func(context.Context, LogoutJob) error
```

### 12.6 长期架构定位与三角色演进蓝图（Provider / Client / Resource）

**产品定义**

> **Authxly 是一个面向 Go 的通用、可组合、可扩展的 OAuth2、OpenID Connect 与 SSO 协议库。**
>
> *Authxly is a modular, composable, and extensible OAuth 2.0, OpenID Connect, and SSO library for Go.*

**参考标杆与吸收原则**

Authxly 持续吸收成熟开源实现的设计精华，同时保持独立抽象与零依赖核心：

| 参考项目 | 重点吸收内容 | 在 Authxly 中的落点 |
|---|---|---|
| [`zitadel/oidc`](https://github.com/zitadel/oidc/blob/main/pkg/op/storage.go) | OP / RP / RS 协议角色划分、协议抽象与扩展能力 | 三角色架构蓝图、可选 `contrib/zitadel` 引擎适配 |
| [`zitadel/zitadel`](https://github.com/zitadel/zitadel/blob/main/proto/zitadel/oidc/v2/oidc_service.proto) | AuthRequest、会话绑定、登录编排与授权生命周期 | `Ledger` 状态机、浏览器绑定、SSO 与退出容错 |
| [`ory/fosite`](https://github.com/ory/fosite/blob/master/compose/compose.go) | OAuth2 授权类型、Strategy 与 Storage 组合 | 可选 `contrib/fosite` 引擎适配、延迟提交与事务隔离 |
| [`smhanov/auth`](https://github.com/smhanov/auth#adding-custom-oauth-providers) 等轻量实现 | 简洁的公开接口与开箱即用的集成体验 | 冻结 2+3 `Provider` 接口、`Routes.Decorate` 与最小装配 |

**三类可独立组合的协议角色**

完整的 OAuth2 / OIDC 体系不仅包含服务端（AS / OP），也包含消费端（RP / Client）与受保护资源端（RS）。Authxly 面向三类角色提供可按需独立引入的能力，而不强制绑定单一引擎或全量引入：

| 角色 | 协议参与方 | 核心职责 | 模块边界与依赖约束 |
|---|---|---|---|
| **Provider** | AS / OP（Authorization Server / OpenID Provider） | 签发授权码与令牌、发现文档、JWKS、UserInfo、内省、撤销、SSO 与退出编排 | 根包冻结 `Provider`（`OAuth2Provider` + `OIDCProvider`）与 `Ledger`；协议引擎以独立子模块 `contrib/fosite`、`contrib/zitadel` 接入，公开核心不绑定单一引擎 |
| **Client** | RP / OAuth2 Client（Relying Party） | 发起 OAuth2/OIDC 登录、S256 PKCE、`state`/`nonce`/`iss` 校验、回调换码、ID Token 验签与 `(Issuer, Subject)` 显式账号绑定 | 独立子模块（当前落点 `contrib/oidcclient`，后续如需扩展通用 OAuth2 Client 仍保持独立子模块），严禁向根模块引入外部依赖，且与 OP 状态严格隔离 |
| **Resource** | RS（Resource Server） | 保护业务 API：RFC 6750 Bearer 提取、RFC 7662 在线内省、单受众与 scope 校验、`503` fail-closed 中间件与 `Principal` 上下文注入 | 落在根模块 `resource/` 子包（M4 已实现），仅使用 Go 标准库，零外部依赖 |

**目标模块布局（按需渐进演进，不建空占位包）**

```text
authxly/                       # 根模块（零外部依赖）：Core、冻结三接口、Ledger、Store/Tx
├── resource/                  # 纯标准库 Resource Server 中间件与 RFC 7662 内省客户端（M4 已实现）
├── providertest/              # 公开零依赖跨引擎协议契约与安全回归测试套件（M7 已实现）
├── storage/
│   ├── memory/                # 进程内事务 Store（根模块，零外部依赖）
│   ├── db/                    # 独立子模块：基于 gala/components/db（Postgres/MySQL/SQLite）
│   └── rdb/                   # 独立子模块：基于 gala/components/rdb（Redis Lua 原子事务）
├── contrib/
│   ├── fosite/                # 独立子模块：Ory Fosite 协议引擎适配
│   ├── zitadel/               # 独立子模块：ZITADEL OIDC 协议引擎适配
│   ├── oidcclient/            # 独立子模块：上游 OIDC RP 与 (Issuer, Subject) 账号绑定
│   ├── authnly/               # 独立子模块：Authnly 宿主会话适配
│   └── authzly/               # 独立子模块：Authzly 宿主策略适配
└── examples/                  # 独立编译示例（装配、安全 UI、多 issuer 挂载等）
```

**已沉淀的工程实践基准**

- **延迟提交（Deferred Commit）**：在授权码兑换与刷新令牌轮换路径中，优先完成签名、声明构造与响应构建准备，再提交事务并输出响应，降低下游签名或声明失败导致误烧一次性凭证的风险。
- **基于 `crypto.Signer` 的动态密钥与保留声明守卫**：以标准库 `crypto.Signer` 抽象签名密钥以平滑对接 KMS/HSM 零重启轮换；所有自定义声明扩展均须经过 19 字段保留声明守卫。
- **安全防线消融验证与标准库优先**：优先使用 Go 标准库安全原语（如 `http.CrossOriginProtection`）；对公共原生客户端遵循 RFC 8252 §8.6 禁止静默同意；通过消融测试验证关键安全检查不可被静默绕过。

## 13. 参考规范与证据

- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) §§3–5、10，OAuth 授权与兑换；[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html) §§2–3，Bearer 使用和错误。
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) §§2、4，安全最佳实践；[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html) §4，PKCE；[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) §2，授权响应 issuer。
- [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) §2，撤销；[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) §2，内省；[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) §§2–3，授权服务器元数据。
- [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) §§2、3.1、5、8、11；[Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) §§3–4；[RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) §2。
- [Authnly core](https://pkg.go.dev/github.com/apus-run/authnly@v0.2.1/core)；[Fosite API](https://pkg.go.dev/github.com/ory/fosite)。前者用于确认宿主公开边界，后者为本阶段选定的内部协议实现。
- 已核实核心接口并完成联编与选定组件测试：[Authzly](https://github.com/apus-run/authzly)、[Gala Authn](https://pkg.go.dev/github.com/apus-run/gala/components/authn)、[Gala Authz](https://pkg.go.dev/github.com/apus-run/gala/components/authz)。

本轮源码证据与未通过项见 §14–22。

- [OAuth 2.1 工作文档](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) 按草案跟踪，不作为已发布 RFC 的符合性声明。以 RFC 6749、RFC 9700 及相应扩展和 OIDC Final 文本建立验收项。
- [OIDC Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0-final.html) 是应用通知扩展，M1 不宣称支持。RP 本地退出、OP 退出、协议授权撤销分别验证。

## 14. 本轮变更

- **验收**。`AUTHXLY_PG=1 ./verify.sh` 通过全部模块的静态检查、竞态测试、PostgreSQL 主备及共享存储测试。七个公开子模块各自通过外部消费检查，Fosite 额外运行 `Example_service`。临时覆盖测试确认误报 DPoP、丢失机器授权元数据、漏注册 `client_credentials` 都会触发测试失败。

- **独立机器授权**。`contrib/fosite/service.go` 增加 `NewService(Config, Dependencies) (http.Handler, error)`。强制机密客户端、存储和机器策略，支持动态客户端。仅发布 `/.well-known/oauth-authorization-server`，不挂载浏览器和 OIDC 路由。可选 `ResourceAuth` 同时控制内省与撤销。原有 `New` 保留完整依赖校验。
- **可独立消费**。公开子模块固定到已推送的依赖版本，移除本地替换。使用 `python3 scripts/check_consumer.py` 从仓库外复跑，发布顺序见 `docs/RELEASE_CANDIDATE.md` §5.2。
- **适配器职责**。`provider.go` 负责浏览器模式装配，`oauth.go` 注册共享端点，`client.go` 处理客户端，`token.go` 分派授权类型。各授权流程与登出在同包独立文件中实现。根模块及冻结接口不增加依赖或方法。

- **按端点包装与授权生命周期**。根包增加 `EndpointMiddleware`，复用两个引擎已有的 `Decorate` 与路径分派。三个 Provider 接口及 `Store`、`Tx` 方法集不变。可执行示例见 `ExampleEndpointMiddleware`。
- **交互一致性**。直接同意、登录恢复和静默授权共用 `bindAccess`。已终止会话无法开始或恢复绑定的同意交互，原待确认记录也无法再读取或完成。登录恢复按已保存的登录开始时间计算十分钟窗口，保留原有 `at` 形参以兼容调用方，忽略传入值。在事务内写入 `interaction.started`，引用为同意交互 ID。交互授权与静默授权共用 `createGrant`。宿主仍负责身份和策略，适配器负责验证请求、原生注册和长期同意。
- **按实例启用授权类型**。`contrib/fosite/token.go` 从同一组已启用处理函数生成发现文档的授权类型列表并分派请求。未启用的类型返回 `unsupported_grant_type`。令牌、设备授权和 PAR 统一解析最多 16 KiB 的表单正文，拒绝 URL 查询参数。授权码兑换将已校验的表单传给 Fosite。默认配置见 `TestFositeDefaultGrants`，可选能力由现有 P1、P2 端到端测试覆盖。
- **验证**。`./verify.sh --root-only` 和 `AUTHXLY_PG=1 ./verify.sh` 均通过，后者实际启动临时 PostgreSQL 主备，覆盖双引擎共享存储与双进程并发兑换。SSO 测试为每个浏览器分配独立 Cookie 容器，重新认证同时更新认证时间。PostgreSQL 故障测试保留只读 `View`，确保丢失响应发生在写提交阶段。另用临时 Go overlay 分别移除 Token 包装、移除交互开始事件、改错默认授权类型名称，三个对应测试均从通过变为失败。

- **P2 协议扩展 · RFC 9101 JAR（JWT-Secured Authorization Request）已实现**：
  - **根包纯标准库 JAR 请求对象验签（`jar.go`、`jar_test.go`、`provider.go`）**：新增 `ClientKeyLookup`、`JARConfig`（`ClientKeys`、`RequireJAR`、`MaxLifetime` 默认 5m、`ClockSkew` 默认 5s）、`JARVerifyInput`、`VerifyRequestObject` 及 `Dependencies.JAR`。仅放行非对称算法（`ES256`/`EdDSA`/`RS256`，拒绝 `alg=none` 及对称签名），强制校验 `iss == client_id`、`aud == issuer`、A26 精确 `exp` 边界、`nbf`/`iat` 偏移与有效期上限，并禁止载荷内嵌套 `request`/`request_uri`。
  - **协议适配（`contrib/fosite/provider.go`）**：仅在 `Dependencies.JAR != nil` 时校验 `ClientKeys != nil`、于发现文档宣告 `request_parameter_supported=true`、`request_object_signing_alg_values_supported`（及 `require_signed_request_object`），并在 `GET /authorize` 与 `POST /par`（FAPI PAR+JAR 联动）验签还原授权参数。
  - **验证与消融**：`scripts/ablation.py` 新增第 13 项 `jar_nested_request_guard`，运行 `python3 scripts/ablation.py` 达成 **13/13 KILLED**；已同步 `README.md`、刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only`。
- **P2 协议扩展 · RFC 9449 DPoP 证明校验（部分支持）**
  - **根包纯标准库 DPoP 验签与防重放（`dpop.go`、`dpop_test.go`、`provider.go`、`engine.go`）**：新增 `DPoPConfig`（`MaxAge` 默认 60s、`ClockSkew` 默认 5s、`RequireDPoP` 开关）、`DPoPVerifyInput`、`DPoPProof`、`DPoPThumbprint`（RFC 7638 SHA-256 base64url）、`VerifyDPoPProof`（仅允许 `ES256`/`EdDSA`/`RS256` 非对称算法，强制 `typ=dpop+jwt`、拒绝内嵌私钥字段 `d`/`p`/`q`/`dp`/`dq`/`qi`/`oth`/`k`、校验 `htm`/`htu` 禁 query 与 fragment、A26 精确 `iat` 过期边界与可选 `ath`/`nonce` 恒定时间比对）、`Ledger.ConsumeDPoP`（原子写入 `dpop/<hash(jkt,jti)>` 防重放）及 `Dependencies.DPoP`；`Ledger.Cleanup` 纳入 `dpop` 队列。
  - Fosite 在 `contrib/fosite/token.go` 中校验请求证明。非法、重放及强制模式下缺失证明返回 400 `invalid_dpop_proof`。成功时仍签发 Bearer，发现文档省略 `dpop_signing_alg_values_supported`。详见 [RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5)。
  - **验证与消融**：`scripts/ablation.py` 新增第 12 项 `dpop_reject_private_jwk`，运行 `python3 scripts/ablation.py` 达成 **12/12 KILLED**；已同步 `README.md`、刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only`。
- **P2 协议扩展 · RFC 9126 Pushed Authorization Requests（PAR）已实现**：
  - **根包零依赖 PAR 状态机（`par.go`、`par_test.go`、`provider.go`、`types.go`、`engine.go`）**：新增 `PARRequestURIPrefix`（`urn:ietf:params:oauth:request_uri:`）、`PARConfig`（`TTL` 默认 60s 上限 10m、`RequirePAR` 开关）、`EventPARCreated` 与 `Dependencies.PAR`；`Ledger` 新增 `PushAuthRequest`（单事务检查客户端启用态、写入 `par/<hash>` 并入队清理队列与审计事件）与 `ConsumeAuthRequest`（强制客户端归属绑定、A26 精确过期边界与严格一次性原子消费）；`Ledger.Cleanup` 纳入 `par` 队列。
  - **协议适配（`contrib/fosite/provider.go`）**：仅在 `Dependencies.PAR != nil` 时于发现文档宣告 `pushed_authorization_request_endpoint`（及 `require_pushed_authorization_requests`）、挂载 `POST /par`（返回 201 Created JSON，支持机密 Basic 与公共客户端 `client_id`，禁止嵌套 `request_uri`），并在 `GET /authorize` 消费 `request_uri` 还原预校验参数（`RequirePAR=true` 时拒绝非 PAR 明文授权请求）。
  - **验证与消融**：`scripts/ablation.py` 新增第 11 项 `par_client_binding_guard`，运行 `python3 scripts/ablation.py` 达成 **11/11 KILLED**；已同步 `README.md`、刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only`。
- **P2 协议扩展 · RFC 8693 OAuth 2.0 Token Exchange 已实现**：
  - **根包零依赖令牌交换契约与事务提交（`exchange.go`、`exchange_test.go`、`provider.go`、`types.go`）**：新增 `GrantTypeTokenExchange`、标准令牌类型 URN（`TokenTypeAccessToken`/`TokenTypeRefreshToken`/`TokenTypeIDToken`/`TokenTypeJWT`）、`TokenExchangeRequest`、`TokenExchangeDecision`、`AllowExchange`、`ExchangeConfig`、`EventTokenExchanged` 与 `Dependencies.Exchange`；`Dependencies.AuthorizeExchange` 执行 fail-closed 策略评估与权限边界守卫（禁止策略返回超出 `RequestedScopes` 的 scope、禁止源令牌不含 `openid` 时凭空签发 `openid`、关闭 `AllowDelegation` 时拒绝 `actor_token`）；`Ledger.PublishExchange` 在单事务内校验主体启用态、会话阻断屏障、机密客户端启用态与目标受众，提交标准 `g/`/`t/` 记录并发射 `token.exchanged` 事件，天然兼容 `InspectToken`/`RevokeToken`/`RevokeSession`。
  - **协议适配（`contrib/fosite/provider.go`）**：仅在 `Dependencies.Exchange != nil` 时校验 `Allow != nil`、在发现文档宣告 `urn:ietf:params:oauth:grant-type:token-exchange` 并在 `POST /token` 分派机密客户端令牌交换（支持 `subject_token` 绑定复核与可选 `actor_token` 委托复核）。
  - **验证与消融**：`scripts/ablation.py` 新增第 10 项 `exchange_scope_escalation_guard`，运行 `python3 scripts/ablation.py` 达成 **10/10 KILLED**；已同步 `README.md`、刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only`。
- **P2 协议扩展 · RFC 8628 Device Authorization Grant 已实现**：
  - **根包零依赖设备授权状态机（`device.go`、`device_test.go`、`provider.go`、`types.go`、`engine.go`）**：新增 `GrantTypeDeviceCode`、`DeviceConfig`（`VerificationURI`/`TTL`/`Interval`/`AccessTTL` 及默认值方法）、`DeviceStatus`、`DeviceState`、`DevicePollResult`、`GenerateUserCode`（RFC 8628 §6.1 8 位无歧义辅音 `XXXX-XXXX`）、`NormalizeUserCode`、3 类事件常量（`EventDeviceStarted`/`EventDeviceApproved`/`EventDeviceDenied`）及 `Dependencies.Device`；`Ledger` 新增 `BeginDevice`、`LookupDeviceByUserCode`、`ApproveDevice`、`DenyDevice` 与 `PollDevice`（强制客户端归属、A26 精确过期边界、RFC 8628 §3.5 `slow_down` +5s 限频步进，并将审批通过的设备码一次性兑换为标准 `g/`/`t/` 绑定，天然兼容 `InspectToken`/`RevokeToken`/`RevokeSession`）；`Ledger.Cleanup` 同步纳入 `dc`/`du` 过期队列。
  - **协议适配（`contrib/fosite/provider.go`）**：仅在 `Dependencies.Device != nil` 时校验 `VerificationURI`、在发现文档宣告 `device_authorization_endpoint` 与 `urn:ietf:params:oauth:grant-type:device_code`、挂载 `POST /device/authorize` 并在 `POST /token` 分派 `GrantTypeDeviceCode`（支持机密 Basic 与公共客户端 `client_id`）。
  - **验证与消融**：`scripts/ablation.py` 新增第 9 项 `device_slow_down_rate_limit`，运行 `python3 scripts/ablation.py` 达成 **9/9 KILLED**；已同步 `README.md`、刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only`。
- **P2 M7（公开契约测试套件与安全防线消融验证）已实现**：
  - **公开零依赖 `providertest/` 套件（`providertest/suite.go`、`providertest/suite_test.go`）**：面向任意 `authxly.Provider` 或标准 OAuth 2.0/OIDC `http.Handler` 提供 `Run(t, Harness)`、`RunProviderContract(t, p, routes)` 与 `GeneratePKCE()`，覆盖 Discovery/JWKS（禁止泄露私钥字段）、Authorize 安全（A08 未知客户端/未登记回调/重复参数拒绝且无 `Location`、S256 PKCE 与 OIDC `nonce` 强校验）、Token/UserInfo/Introspect/Revoke 安全头（`Cache-Control: no-store`、`WWW-Authenticate`）、端到端授权码流与重放吊销（A01/A12）及用户拒绝流（A07）。已纳入 `contract_test.go` 零依赖与公开 API 类型门禁及 `api-snapshot.sh`。
  - **安全防线消融验证脚本（`scripts/ablation.py`）**：在隔离临时目录内逐项破坏 8 条核心安全防线（A26 密钥过期边界、恒定时间 HMAC 校验、客户端禁用阻断认证、19 字段保留声明守卫、SPEC §7 活跃签名密钥 JWKS 一致性、RFC 8252 非回环 HTTP 回调拦截、OAuth 2.1 Refresh Token 重用整族撤销、RFC 7662 RS 拒绝非 Bearer `token_type`），内置 `[no tests to run]` 基线守卫，8/8 全部 `KILLED`。
  - **多 issuer 同进程示例与适配器工程基准**：新增 `examples/multi_issuer.go` 与 `examples/multi_issuer_test.go`（按固定 HTTPS `Host` 路由 + `authxly.Namespace` 分区隔离）；确认 `contrib/fosite` 已落地延迟提交（deferred commit）与 RFC 8252 §8.6 原生公共客户端禁止静默同意（`isNativePublicClient`）。
  - 已刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only` 与 `python3 scripts/ablation.py`。
- **P2 M6（动态客户端凭据解耦）已实现**：
  - **根包解耦契约与零依赖凭据轮换（`client.go`、`provider.go`、`client_test.go`）**：新增 `MinClientSecretBytes = 32`、`LookupClient`、`ClientAuthenticator`、`ClientSecret{ID, Hash, ExpiresAt}`、标准库加盐 HMAC-SHA256 哈希与恒定时间校验（`HashClientSecret`、`VerifyClientSecret`、`VerifyClientSecrets`，按 A26 精确边界 `now.Before(ExpiresAt)` 支持重叠轮换）；`Ledger.SaveClientSecrets` 将机密凭据哈希独立持久化在 `csec/<clientID>`（与 `client/<clientID>` 元数据完全隔离，空切片即撤销全部凭据），`Ledger.VerifyClientSecret` 在单事务内联合复核客户端启用态、非公共客户端约束与哈希匹配并直接满足 `ClientAuthenticator`；`Dependencies` 新增可选 `LookupClient` 与 `AuthenticateClient`，提供防御性拷贝的 `ResolveClient` 与 fail-closed 的 `VerifyClient`。
  - **双引擎接入**：`contrib/fosite/provider.go` 支持在提供 `Dependencies.LookupClient` 时允许零静态 `Config.Clients` 启动，全链路（`/authorize`、`/authorize/resume`、`/approve`、`/token`、`/revoke`、`client_credentials`、`refresh_token`、`checkBinding`）接入动态客户端解析与 `verifyClientSecret`（操作故障映射 503）；`contrib/zitadel/storage.go` 新增 `AuthorizeClientIDSecret`，配置 `Dependencies.AuthenticateClient` 时委托 `deps.VerifyClient` 校验。
  - 根模块保持零外部依赖，三个冻结 Provider 接口与 `Store`/`Tx` 保持不变，已刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only` 与 3 轮 `-race` 校验。
- **P2 M5（动态密钥与通用声明扩展）与根包文件收拢已实现**：
  - **根包单字命名收拢**：生产代码收拢为 `doc.go` + `types.go`、`store.go`、`provider.go`、`engine.go`、`recovery.go`、`client.go`、`sso.go`、`refresh.go`、`consent.go`、`backchannel.go`（10+1 文件），测试文件同步收拢为 1-to-1 镜像结构，零导出 API 变化。
  - **动态 `KeySet`（`keys.go`、`keys_test.go`）**：新增 `AlgRS256`/`AlgES256`/`AlgEdDSA`、`SigningKey`（基于 `crypto.Signer`，兼容 KMS/HSM）、`PublicKey`、`KeySet`、`ResolvePublicKeys`、`ResolveSigningKey`（支持原子快照与 SPEC §7 活跃密钥一致性校验）、`RotatingKeySet`（并发安全 `PrePublish`→`Switch`→`Retire` 零重启轮换）与 `SupportedAlgorithms`。
  - **通用 `ClaimsSource`（`claims.go`、`claims_test.go`）**：新增 `ClaimsTarget`（`ClaimsTargetIDToken`/`ClaimsTargetUserInfo`）、`ClaimsRequest`、`ClaimsSource`、`ClaimsSourceFunc`、`ChainClaims`、`SanitizeClaims`、`IsReservedClaim`、`ReservedClaims` 与 `Dependencies.CustomClaims`，强制过滤全部 19 个 OIDC/OAuth2 保留声明。
  - **双引擎接入**：`contrib/fosite` 接入 `Dependencies.KeySet`（发现文档算法列表、动态 `/jwks`、`id_token_hint` 验签、`redeem` 动态签名密钥与延迟提交、`NotifyLogout`）与 `Dependencies.ClaimsSource`（ID Token 与 `/userinfo`）；`contrib/zitadel` 新增 `WithKeySet` 并在 `SetUserinfoFromScopes` 接入 `Dependencies.CustomClaims`。
  - 根模块保持零外部依赖，三个冻结 Provider 接口与 `Store`/`Tx` 保持不变，已刷新 `PUBLIC-API.txt` 并通过 `./verify.sh --root-only` 与 5 轮 `-race` 并发轮换压测。
- **M1.7.1 可靠性内核与发布工程增量融合**：在不影响既有 P1（M2.1–M2.5）、P2（M3 `contrib/oidcclient`、M4 `resource/`）与 Gala 统一存储（`storage/db`、`storage/rdb`）的前提下，完整吸收 `authxly-all/Authxly-M1.7.1` 核心可靠性契约与发布工程：
  - `store.go`：`Update` 在 `Commit()` 失败时统一返回 `errors.Join(ErrCommitUnknown, err)`。
  - `recovery.go` / `ops.go` / `ledger.go` / `sso.go` / `provider.go`：新增 `ErrCommitUnknown`、`EndSession`、`UpdateOnce`（事务内幂等回执 + 提交未知权威核查）、租约保护的 `work/event/` 与 `work/end/` 队列、`Ledger.DrainEvents`、`Ledger.RetryLogout`、`Ledger.RetryLogouts`（失败移至队尾防队头阻塞）；`ops.go` 的 `DeliverEvents`/`OutboxOldest` 统一复用 `work/event/` 队列，原只读探针更名为 `ReadyCheck`（`ReadyHandler` 继续可用）。
  - `maintenance.go`：新增 `Checkpoint`、`Ready(ctx, store, expected)`（防旧快照回退）、`Ledger.Backfill`（旧索引与退出队列幂等回填）与 `Ledger.Reclaim`（分桶 32 字节精确 SHA-256 摘要归档 `receipt` 与 `f/` 撤销屏障，`blocked` 同步检索热记录与归档桶）。
  - 文档与工程脚手架：新增 `doc.go`、`COMPATIBILITY.md`、`QUICKSTART.md`、`STORAGE.md`、`BENCHMARKS.md`、`PUBLIC-API.txt`、`api-snapshot.sh`、`bench.sh`、`recovery_test.go`、`maintenance_test.go`、`usage_test.go`、`benchmark_test.go`。根模块通过 `./verify.sh --root-only`（零外部依赖 + `go vet` + `-race`）与核心路径性能基准。
- **P2 M4（Resource Server 保护 `resource/`）已实现**：在根模块新增零外部依赖子包 `resource/`（`resource.go`、`introspect.go`、`middleware.go`、`resource_test.go`），补齐 Provider / Client / Resource 三角色闭环。提供 RFC 6750 仅 Header `ExtractBearer`、`Principal` 上下文与防御性拷贝（`WithPrincipal`、`FromContext`、`HasScope`/`HasAllScopes`/`HasAnyScope`）、RFC 7662 `Introspector`（HTTPS 端点约束、URL 编码 Basic 凭据、禁止跟随重定向、64 KiB 响应上限、单值/数组 `aud`、`iss`、A26 精确 `exp`/`nbf` 边界、拒绝 `refresh_token` 等非 `Bearer` 类型）、`Middleware` 与 `RequireScopes` 路由守卫及 `503` fail-closed（`Cache-Control: no-store`）。同步纳入 `contract_test.go` 的 `TestPublicAPIHasNoThirdPartyTypes` 与 `TestCoreDependencies` 门禁，并通过 `./verify.sh --root-only`（`-race`）。
- **长期架构定位同步（R2）**：更新文档头、§12.1、§12.3、§12.4 并新增 §12.6，正式确立 Authxly 面向 **Provider（AS/OP）**、**Client（RP/OAuth2 Client）**、**Resource（RS）** 三类可独立组合角色的通用 Go 身份协议库定位；明确冻结不变项（`Provider`/`OAuth2Provider`/`OIDCProvider`/`Store`/`Tx`、根模块零外部依赖、统一 `storage/memory|db|rdb`）、明确非目标，以及 M4–M7 后续演进边界。
- **P2 M3（上游 OIDC 身份源 / Upstream OIDC RP）已实现**：新增独立可选模块 `contrib/oidcclient`（基于 `go-oidc/v3` 与 `golang.org/x/oauth2`），保持 RP 与 OP 状态严格分离（独立浏览器绑定 Cookie `__Host-ax_up_bind` 与独立 `Store` 命名空间），提供 `Client`（`StartLogin`、`CompleteCallback`、`CallbackHandler`、`BeginLogin` 适配器）及 `AccountLinker` / `StoreLinker`。全流程强制 S256 PKCE、`nonce`、非对称签名算法白名单、RFC 9207 `iss`、一次性浏览器绑定状态原子消费（含 A26 精确过期边界）、`prompt=login`/`max_age` 下的 `auth_time` 校验以及可选 UserInfo `sub` 一致性校验；账号绑定严格以 `(Issuer, Subject)` 为主键，绝不按邮箱自动合并。新增 `internal/providercheck/m3_upstream_test.go` 双 OP 真实联合登录端到端集成测试，并接入 `verify.sh`。根模块保持零外部依赖，三个冻结 Provider 接口与 `Store`、`Tx` 不变。

| 路径 | 状态 |
|---|---|
| storage/memory | 进程内事务，已实现并测试 |
| storage/db | 基于 Gala components/db 的通用关系型适配器（独立模块） |
| storage/rdb | 基于 Gala components/rdb 的通用 Redis 适配器（独立模块） |
| contrib/fosite | 可选实现（独立模块） |
| contrib/zitadel | 可选 OP 与 Store 适配（独立模块） |
| contrib/authnly | Authnly 会话适配器（独立模块） |
| contrib/authzly | Authzly 策略适配器（独立模块） |
| contrib/oidcclient | 上游 OIDC 身份源 RP 适配与 `(Issuer, Subject)` 账号绑定（独立模块） |
| internal/providercheck | 跨引擎验证与双 OP 联合登录测试，独立测试模块 |

## 15. 验证证据

Go 1.27.5，PostgreSQL 17.12。RESULTS.txt 为完整脚本输出。TestCompare 每引擎 15 场景，Memory 上 -race -count=3 共 90 次通过，含两引擎 services、manage 各 3 次。TestShared 在 Memory、bbolt 各三轮和 PostgreSQL 一轮通过。每轮均运行两个引擎的第二租户管理测试。PostgreSQL 轮额外执行两个引擎的 services。TestRevokeAcrossPools 在普通、Race、standalone Race 模式各通过一次。冻结契约和独立装配通过。

独立消费模块通过只读构建。根模块 go list -m all 只包含自身。Memory、PostgreSQL 与 bbolt 共用 CRUD、字节隔离、命名空间、取消、回滚、八方确认及发布竞争、重复令牌写入失败后的回滚与会话阻断测试。bbolt 关闭重开后可读已提交值。

三个后端分别通过授权码、S256、OIDC 验签、UserInfo、两个 RP、纯 OAuth、资料隔离和重复确认。只有 PostgreSQL 跑了十轮双进程竞争、同步主备、数据库触发器故障注入、响应丢失与发放中撤销。测试中独立子进程使用测试身份策略。Gala 为组件测试，未启动完整服务。

## 16. 复跑

Go 1.27.5，Linux 普通用户、C 编译器、CGO、Bash、OpenSSL，本次使用 PostgreSQL 17.12，需将其 initdb、pg_ctl、pg_basebackup、psql 加入 PATH。保留 55439、55440 空闲，需模块缓存或模块代理。执行 ./verify.sh，结果见 RESULTS.txt。普通 go test ./... 不跨独立模块。测试脚本只使用临时环境，不要传生产凭据。

## 17. M1 状态

M1.7（发布候选）已完成全部 P0 交付与文档/脚本收口（详见 `docs/RELEASE_CANDIDATE.md`）。根模块已通过 `./verify.sh --root-only` 零依赖与 `-race` 验证；在宿主机 Go 1.27.5 执行 `./verify.sh`（及预发环境多节点/真实浏览器/OIDF 一致性复验）后即可作为首个生产版本基线，后续按需推进 §12.3 的 P1 储备项。
