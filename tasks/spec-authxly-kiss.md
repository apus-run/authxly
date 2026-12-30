# Authxly 轻量接入与组合扩展决策

本记录解释为什么保留这些入口，以及何时值得新增抽象。具体行为以[协议规格](../docs/SPEC.md)为准，版本和验收证据以[发布记录](../docs/RELEASE_CANDIDATE.md)为准。

## 1. 从四个项目取舍

| 参考项目 | Authxly 的选择 | 取舍 |
|---|---|---|
| [zitadel/oidc](https://github.com/zitadel/oidc/blob/main/README.md) · [OP 存储](https://github.com/zitadel/oidc/blob/main/pkg/op/storage.go) | 提供方、上游客户端、资源验证可独立引入 | 原生 OP 存储留在适配器。自定义存储只需实现事务 KV，代价是宿主必须理解隔离和提交语义 |
| [zitadel/zitadel](https://github.com/zitadel/zitadel/blob/main/proto/zitadel/oidc/v2/oidc_service.proto) | 宿主持有会话，协议层用一次性交互关联授权请求 | 账号、MFA 和页面沿用宿主实现。宿主负责跨实例会话查询和退出重试 |
| [ory/fosite](https://github.com/ory/fosite/blob/master/compose/compose.go) | 在适配器内部组合处理函数、策略和存储 | 同一实例的发现文档和令牌分派共用授权类型列表。原生工厂不进入根包 |
| [smhanov/auth](https://github.com/smhanov/auth/blob/master/provider.go) | 用场景入口、函数适配和可运行示例降低接入成本 | 只需要机器授权时显式选 `NewService`，避免用空登录回调凑齐配置，也避免遗漏依赖时自动降级 |

## 2. 完成条件

| 优先级 | 业务方能观察到的结果 | 验证依据 |
|---|---|---|
| P0 能力声明 | 发现文档只宣告已接入的流程。Fosite 校验 DPoP 证明后仍签发 Bearer，省略 DPoP 能力声明 | [默认授权类型](../internal/providercheck/p1_m2_test.go)与[扩展端点测试](../internal/providercheck/rfc_extensions_test.go) |
| P0 独立安装 | 每个公开子模块都能按自己的正式版本在空 Go 项目编译，无需本地替换 | [正式版本安装验收](../docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)。本地预演只验证当前源码 |
| P1 机器授权 | 静态和动态机密客户端无需浏览器会话或签名密钥。缺少必要依赖时构造失败。提交结果未知时不返回凭据 | [机器授权契约](../docs/SPEC.md#51-机器授权)与[入口测试](../contrib/fosite/service_test.go) |
| P1 组合 | 按名称包装 Token 时，登录、批准、回调和其他端点继续沿用原路由 | [端点测试](../internal/endpoints/router_test.go)与[双引擎中间件](../internal/providercheck/layers_test.go) |
| P2 维护 | 共享逻辑在同一包内复用，既有调用方无需改变导入路径 | [冻结契约](../contract_test.go)与[跨引擎测试](../internal/providercheck/compare_test.go) |

## 3. 新增能力前的判断

1. **先复用。** 整个入口使用 `Wrap`，特定端点在引擎装配时传入 `EndpointMiddleware`。策略用 `AllOf`，声明用 `ChainClaims`。只有消费方确实需要不同实现时才定义小接口。
2. **再决定归属。** 只服务一个引擎的逻辑留在对应适配器。两个独立实现需要相同语义且有共同契约测试时，再考虑放入根包。保持根模块零外部依赖，不扩大已冻结接口。
3. **做删除实验。** 在隔离副本中移除候选抽象，检查调用方是否需要重复实现逻辑、公开行为是否丢失。若两者都没有，优先删掉抽象。涉及权限或事务时先补拒绝、并发和回滚断言。只把依赖移到另一个模块，不算减少生产依赖。

## 4. 暂缓范围

- 完整 DPoP 需要签发、刷新、内省和资源端共同验证密钥绑定。未完成端到端互操作验证前，保留[当前能力限制](../docs/SPEC.md#52-fosite-可选能力)。
- 第二个引擎有实际业务需求时，先写共同契约测试再接入扩展。没有接入的能力在[引擎矩阵](../docs/RELEASE_CANDIDATE.md#2-提供方能力矩阵)中标明。
- 用户目录、组织治理、业务权限引擎、管理后台和通用插件生命周期留给宿主。独立 OAuth2 上游客户端等新角色扩展按真实用例评估。
