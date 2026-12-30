# Authxly 发布与验收记录

[正式版本表](#53-正式版本安装验收)是 `scripts/check_consumer.py --released` 的版本来源。根模块和每个公开子模块独立打标签。本文区分代码支持、自动化测试实际覆盖的场景和部署方仍需验证的条件。

> **[v0.2.0-rc.2 候选版](#54-候选版安装验收)。** 功能范围为[第一阶段](#12-第一阶段工作区验收)和[第二阶段](#13-第二阶段存储验收)。第三、四阶段暂缓。统一交互与部分授权、命名端点中间件、管理服务和 Worker 不列入本次验收。

## 1. 核心验收矩阵

下表记录当前源码的测试覆盖，已发布版本见 [§5.3](#53-正式版本安装验收)。双引擎指 Fosite 和接入 Authxly Ledger 的 ZITADEL OP。测试使用本地 TLS 服务或直接调用 HTTP 处理器模拟请求。

| ID | 验收目标 | 测试入口与实际覆盖 |
|---|---|---|
| A01 | OIDC 授权码登录 | [TestCompare](../internal/providercheck/compare_test.go) 两个引擎均完成换码、ID Token 验签、nonce 与 UserInfo 主体核对 |
| A02 | 纯 OAuth 授权 | [TestMemoryFlow](../contrib/fosite/flow_test.go) Fosite 的 `read` 范围取得访问令牌，无 ID Token，访问 UserInfo 失败 |
| A03 | 两个 RP 共享登录 | [TestSSOM14](../internal/providercheck/sso_test.go) 访问第二个 RP 不重复登录，分别授权 |
| A04 | 同浏览器多标签页 | [TestSSOM14](../internal/providercheck/sso_test.go) 两个交互按相反顺序批准，各自保留原请求 |
| A05 | 强制重新认证 | [TestSSOM14](../internal/providercheck/sso_test.go) 验证 `prompt=login` 下旧会话被拒，更新 `AuthTime` 与 `ReauthenticatedFor` 后可恢复。[TestIdentitySatisfiesAuth](../sso_test.go) 单测覆盖 `max_age=0` |
| A06 | 静默授权 | [TestSSOM14](../internal/providercheck/sso_test.go) 未登录或缺少同意时不展示 UI。[TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 验证已记住同意时可静默换码 |
| A07 | 拒绝同意 | [TestCompare](../internal/providercheck/compare_test.go) 的 `deny` 检查 `access_denied`、原 state、无 code 及重复拒绝失败 |
| A08 | 未登记回调与重复参数 | [TestClientBoundary](../contrib/fosite/provider_test.go) 拒绝其他回调。[TestMemoryFlow](../contrib/fosite/flow_test.go) 检查重复回调返回 400 且无 Location |
| A09 | 确认前变更客户端版本 | [TestCompare](../internal/providercheck/compare_test.go) 的 `revision` 与 `external-revision` 在两个引擎分别使用同库和外部目录，展示同意页后仅更新版本。旧请求被拒绝，无重定向、无授权通知。新请求只签发一次授权并完成换码、验签和 UserInfo 校验 |
| A10 | 策略拒绝与部分范围 | [TestPolicyAllowAndDeny](../contrib/authzly/adapter_test.go) 覆盖范围、受众和依赖错误。[TestCompare](../internal/providercheck/compare_test.go) 的 `policy-before` 检查兑换前撤权 |
| A11 | 依赖不可用 | [TestDependencyOutages](../internal/providercheck/outage_test.go) 在双引擎的授权、确认、换码、UserInfo、内省、撤销、退出及 JWKS 路径注入故障，验证脱敏和不交付凭据，区分提交前取钥失败与提交后清理失败。[TestSSOM14](../internal/providercheck/sso_test.go) 验证登录服务恢复后可继续原交互。[刷新测试](../internal/providercheck/hardening_review_test.go) 另验 Fosite 原刷新令牌可用 |
| A12 | 同码并发和重用 | [TestCompare](../internal/providercheck/compare_test.go) 的 `concurrent` 只允许一次成功。[TestFlow](../contrib/fosite/flow_test.go) 用 PostgreSQL 双进程检查重用撤权 |
| A13 | 事务回滚与提交结果未知 | [TestUpdateCommitUnknownAndUpdateOnce](../store_test.go) 检查回执。[TestServiceUnknownCommit](../contrib/fosite/service_test.go) 检查只提交一次、503 和无凭据 |
| A14 | 签发期间撤权 | PostgreSQL [TestFlow](../contrib/fosite/flow_test.go) 在写提交前设置会话阻断。[TestRevokeAcrossPools](../contrib/fosite/revoke_pg_test.go) 检查跨连接池可见性 |
| A15 | 内省受众隔离 | [TestCompare](../internal/providercheck/compare_test.go) 的[资源端点断言](../internal/providercheck/services_test.go) 检查错误受众只返回 `active=false` |
| A16 | 撤销隔离 | [TestCompare](../internal/providercheck/compare_test.go) 的[资源端点断言](../internal/providercheck/services_test.go) 检查非持有客户端不能撤销、重复撤销幂等、另一令牌仍有效 |
| A17 | 当前设备退出 | [TestSSOM14](../internal/providercheck/sso_test.go) 当前会话的两个 RP 令牌失效，另一台设备的会话仍有效 |
| A18 | 结束宿主会话失败 | [TestSSOM14](../internal/providercheck/sso_test.go) 返回 503 后保留阻断与待办，重试不影响新会话 |
| A19 | 主体禁用后恢复 | [TestCompare](../internal/providercheck/compare_test.go) 的 `manage` 检查旧授权不复活 |
| A20 | 跨租户隔离 | [TestMultiIssuerRouterIsolation](../examples/multi_issuer_test.go) 检查 Host 白名单和同名键分区。[TestShared](../internal/providercheck/compare_test.go) 在第二个命名空间执行授权管理 |
| A21 | 签名密钥轮换 | [TestRotatingKeySetZeroRestartLifecycle](../keys_test.go) 检查分阶段切换。[TestZitadelOverlap](../internal/providercheck/rotation_test.go) 检查新旧验证公钥共存 |
| A22 | 发现文档与端点一致 | [TestFositeDefaultGrants](../internal/providercheck/p1_m2_test.go)、[TestServiceOnly](../contrib/fosite/service_test.go) 及 [TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go) 检查默认授权、机器模式与扩展声明 |
| A23 | 事件和错误脱敏 | [TestOutboxDeliveryAndRedaction](../recovery_test.go) 检查事件内容，[错误响应测试](../internal/providercheck/hardening_review_test.go) 检查依赖错误未透传。宿主日志另行审查 |
| A24 | 消费失败与重启恢复 | [TestOutboxRestart](../storage/db/outbox_test.go) 用 SQLite 文件跨进程验证消费回调报错和写入后未确认即退出。前者可立即重试，后者在租约到期时恢复。重投保留原事件 ID 和队列顺序，`UpdateOnce` 保证同库业务写入只提交一次，后续事件可正常出队 |
| A25 | 浏览器绑定、CSRF、Origin | [TestLogoutServiceEndToEnd](../internal/ssohttp/ssohttp_test.go) 检查缺少 Origin、错误 CSRF 和缺少 Cookie。[TestSSOM14](../internal/providercheck/sso_test.go) 检查跨浏览器批准失败 |
| A26 | 精确过期边界 | [TestClockBoundariesAndOrphanConfirmedCleanup](../recovery_test.go) 检查交互、授权码、令牌和登录到期时失效，[TestClientSecretHashAndOverlapRotation](../client_test.go) 检查凭据到期边界 |

### 1.1 刷新、设备授权、令牌交换与 DPoP 回归

[§5.3 的维护版](#53-正式版本安装验收)已包含这些 P0 修复，存量凭据处理见 [SPEC §10](SPEC.md#10-事件与恢复)。下表按工作区源码复验。候选版的切换要求见 [SPEC §6.2](SPEC.md#62-第一阶段迁移边界)。

| 场景 | 验收证据 |
|---|---|
| 刷新族撤销 | [TestRefreshGrantLifetime](../refresh_test.go) 将时钟推进到授权记录清理后，验证正常刷新族仍可用，清理前后主动撤销、两条换码路径的授权码重用、旧记录撤销均持续生效。[TestExpiredRefreshHasNoEffectBeforeCleanup](../refresh_test.go) 验证过期凭据不能撤销后继令牌 |
| 刷新范围 | [TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 验证移除 `profile` 后 UserInfo 不再返回姓名。[扩展端到端测试](../internal/providercheck/rfc_extensions_test.go) 验证移除 `openid` 后返回 401，原访问令牌和刷新族范围不变 |
| 设备与交换 | [TestCheckedDeviceRedemption](../device_test.go) 验证策略拒绝及提交前退出。[TestDeviceClientRevision](../device_test.go) 和 [TestExternalDeviceRevision](../device_test.go) 验证本地及外部目录更新后，旧申请无法继续批准或轮询签发。[TestGrantRegistration](../contrib/fosite/provider_test.go) 在客户端认证期间更新登记，验证 PAR 和设备申请拒绝旧版本，重试可成功。[TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go) 验证无效设备记录不签发、收窄令牌用于交换时的范围、受众隔离与撤销归属。清理后复查已撤销令牌，并以一枚未撤销的令牌作对照 |
| DPoP 记录时机 | 同一扩展测试覆盖授权码、刷新、设备、交换和机器授权。客户端认证失败后同一证明仍可用于合法请求，成功消费后再次使用被拒绝 |
| 交换边界与清理 | [TestExchangeDecisionBounds](../exchange_test.go) 核对策略结果的受众和范围。[TestExchangeCleanupAtScheduledTime](../exchange_test.go) 检查交换授权与令牌按期删除 |
| 提交结果未知 | [TestRefreshUnknownCommit](../refresh_test.go) 检查轮换失败不交付授权、已提交的撤销仍生效。扩展端到端测试在设备申请、交换签发和 DPoP 写入提交后模拟回执丢失，要求 503 且无凭据 |

### 1.2 第一阶段工作区验收

| 行为 | 回归测试 |
|---|---|
| 单一目录 | [TestClientRegistry](../registry_test.go) 对照静态与账本目录，检查密钥、未知客户端、切片隔离和空白名单。[TestServiceOnly](../contrib/fosite/service_test.go) 验证无关的账本登记不会覆盖静态目录 |
| 强类型授权 | [TestTypedGrantIsAuthoritative](../registry_test.go) 在协议数据与账本冲突时检查主体、受众、实际范围、刷新上限及归属。越界轮换失败后原凭据仍可用 |
| 创建与消费请求 | [TestRequestRegistrationRevision](../registry_test.go) 在同库和外部目录复核登录、PAR、设备请求的登记版本。[TestPARCommitUnknown](../par_test.go) 检查消费回执丢失后不返回请求，也不允许重复消费 |
| 版本与白名单 | [TestExternalRegistryRevision](../registry_test.go) 检查登录、PAR、批准与拒绝、静默同意、访问和刷新，并确认漏传外部目录时凭据不可用。[TestGrantTypesAreExplicit](../registry_test.go) 和 [TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go) 检查实例已启用但客户端未获准的授权类型 |
| 签发与目录故障 | [TestDynamicServiceClient](../contrib/fosite/service_test.go) 验证策略执行期间版本变化后不签发机器令牌。[TestExchangeOnlyClient](../contrib/fosite/provider_test.go) 验证静态客户端可只登记交换目标受众。[TestDependencyOutages](../internal/providercheck/outage_test.go) 验证换码、UserInfo、内省和撤销遇到目录故障时返回 503，包括提交结果未知与拒绝同时发生的情况 |
| 外部目录完整流程 | [TestP1M2FositeEndToEnd](../internal/providercheck/p1_m2_test.go) 只在外部目录登记，检查换码、公共客户端不附赠刷新令牌、撤销、退出回跳、目录故障或缺少版本后的重试、仅向新地址投递及无目标时的跳过统计。[TestConsentReadFailure](../contrib/fosite/provider_test.go) 检查历史同意读取失败后不覆盖原记录 |
| 退出地址复查 | [TestRegistryLogoutRecheck](../internal/providercheck/registry_test.go) 在两个引擎覆盖静态地址、提交前撤下地址、停用及目录故障。协议库中残留相同地址也不回退 |

### 1.3 第二阶段存储验收

[storetest.Run(t, store)](../storetest/suite.go) 仅依赖公开接口，在临时命名空间写入测试数据。第三方应提供可丢弃的存储实例。内存、加密与命名空间组合、SQLite、miniredis 和临时 PostgreSQL 均运行同一套测试。

| 行为 | 回归证据 |
|---|---|
| 存储契约 | [内存与包装](../storage/memory/memory_test.go)、[SQL](../storage/db/db_test.go)、[Redis](../storage/rdb/rdb_test.go) 和 [TestPostgresStore](../contrib/fosite/pg_test.go) 检查快照、切片隔离、写后读、删除、回滚、取消、panic 后释放锁、回调报错不重放、命名空间、缺失键并发创建和单次消费 |
| 回滚与重试 | 测试用 `storetest.RetryOnce` 仅在确认完整回滚后再次尝试。[TestRetryOnceRequiresCleanRollback](../retry_test.go) 检查清理失败后不重试。[TestRetryDiscardsCandidate](../retry_test.go) 验证撤销、过期、清理计数、其他消费者领取及客户端版本变化。[TestDPoPProofVerificationAndReplayProtection](../dpop_test.go) 复核重试时证明期限。[上游登录测试](../contrib/oidcclient/client_test.go) 验证重试时重新检查登录状态有效期 |
| 对外交付 | [TestCompare](../internal/providercheck/compare_test.go) 的 `retry` 在两个引擎完成换码与 UserInfo，断言授权通知一次、事件序列无重复。`lost-ack` 和 ZITADEL 的 `lost-ack-cleanup` 检查回执丢失后返回 503、无凭据、原授权码不能再用且换码事件仅一次。退出与消费回执见 [TestUnknownLogoutResult](../retry_test.go) 和 A24 |
| 租约 | [TestLeaseLost](../storage/rdb/rdb_test.go) 检查失去租约时不提交且返回冲突。[TestViewLeaseAndCancellation](../storage/rdb/rdb_test.go) 检查争用取消、快照失效及新持有者的锁仍存在。[TestLostCommitReply](../storage/rdb/rdb_test.go) 在 miniredis 写入后丢弃连接回执，确认返回提交结果未知，数据仍存在 |

[TestReadDiscardsInvalidSnapshot](../retry_test.go) 验证失效的快照不会交付已读数据或把冲突误报为记录不存在。账本及双引擎通过测试包装模拟重试和回执丢失。内置适配器保留串行写入，未做吞吐承诺。

## 2. 提供方能力矩阵

ZITADEL 一列仅指使用 [`*zitadel.Storage`](../contrib/zitadel/storage.go) 的适配路径。直接挂载其他原生 OP 存储的行为取决于原生配置。「未接入」只表示 Authxly 适配层未提供对应能力。

| 能力 | `fosite.New` | `fosite.NewService` | ZITADEL 适配路径 |
|---|---|---|---|
| OIDC 授权码、S256、UserInfo | 支持 | 无浏览器路由 | 支持，要求 openid 和 nonce |
| 纯 OAuth 授权码 | 支持 | 不支持 | 不支持，要求 openid |
| 公共客户端 | 支持 | 不支持 | 适配与测试范围为机密客户端 |
| `client_credentials` | 配置 `AllowService` | 唯一授权类型 | 未接入 |
| 内省与撤销 | `ResourceAuth` | `ResourceAuth` | `ResourceAuth`。关闭时从发现文档移除，路径返回 404 |
| RP 发起退出 | `EndSession` | 不支持 | `EndSession`。关闭时从发现文档移除，路径返回 404 |
| 刷新轮换、长期同意、后通道退出 | 按配置启用 | 不支持 | 未接入 |
| 客户端目录 | 静态配置或 `ClientRegistry` | 仅机密客户端 | `ClientRegistry` 生成原生客户端，限 Basic 授权码 |
| 动态密钥与扩展声明 | 活跃签名器须为 RSA 私钥，支持 ID Token 和 UserInfo 扩展声明 | 无 OIDC 签名与声明 | `WithKeySet` 提供动态 JWKS，保留原生签名器。扩展声明接入 UserInfo |
| 设备授权、令牌交换、PAR、JAR | 按配置启用 | 不支持 | 未接入 |
| DPoP | 仅令牌端点证明校验与防重放 | 同左 | 未接入 |

DPoP 校验成功后仍签发 Bearer。完整的发送方约束不在上述能力范围内。上游 RP 和资源中间件是独立模块或包，可分别运行[联合登录测试](../internal/providercheck/m3_upstream_test.go)与[资源服务测试](../resource/resource_test.go)。

## 3. 模块与依赖

下列版本取自各模块的 `go.mod`，表示 Go 工具链要求。模块自身的发布版本见 §5.3。

| 模块 | Go | 主要依赖或限制 |
|---|---|---|
| [根模块](../go.mod) | 1.25.0 | 仅标准库，包含 `resource`、`providertest`、`storetest`、`storage/memory` |
| [storage/db](../storage/db/go.mod) | 1.27 | Gala DB 与 GORM。自动化使用 SQLite 和可选 PostgreSQL |
| [storage/rdb](../storage/rdb/go.mod) | 1.27 | Gala Redis，测试使用 miniredis |
| [contrib/authnly](../contrib/authnly/go.mod)、[contrib/authzly](../contrib/authzly/go.mod) | 1.27.5 | 分别对接宿主会话与授权策略 |
| [contrib/oidcclient](../contrib/oidcclient/go.mod) | 1.27.5 | go-oidc 和 oauth2 |
| [contrib/fosite](../contrib/fosite/go.mod) | 1.27.5 | Ory Fosite 与 go-jose，测试还使用存储和宿主适配相关依赖 |
| [contrib/zitadel](../contrib/zitadel/go.mod) | 1.26.0 | ZITADEL OIDC 与 go-jose |
| [examples](../examples/go.mod)、[internal/providercheck](../internal/providercheck/go.mod) | 1.27.5 | 仓库内示例和跨引擎测试，使用本地替换，不单独发布 |

## 4. 部署与回退检查

[§5.5](#55-旧宿主迁移与回退演练)记录旧宿主升级、跨代混装和 SQLite 隔离演练。正式发布前按[迁移方案 §8](../tasks/spec-authxly-api-migration.md#8-验收与发布)复核最终版本依赖。生产切换前仍须在目标环境完成[分区交接、回退和恢复演练](../tasks/spec-authxly-api-migration.md#7-数据交接切流与回退)。

- 在目标环境验证实际数据库、隔离级别、Redis 拓扑和故障切换。仓库测试未覆盖真实 MySQL、Redis 哨兵或集群切换。
- 上线前检查存储迁移、命名空间、签名密钥与宿主会话引用的可用性。切换引擎或恢复备份时保留撤权状态和验证旧令牌所需的公钥。详见[存储契约](SPEC.md#6-事务与存储)与[事件和恢复](SPEC.md#10-事件与恢复)。
- 真实浏览器跨域行为、代理配置、RP 本地退出和外部协议认证需单独验收。表中的测试通过不代表已取得认证。

## 5. 复跑与发布

### 5.1 自动化验收复跑

从仓库根目录执行。普通 `go test ./...` 只遍历当前 Go 模块。[verify.sh](../verify.sh) 始终关闭工作区检查根模块零依赖。当前分支用 `--workspace` 联调子模块并逐模块运行只读 `go vet` 和竞态测试。未指定该选项时，各子模块按自己的 `go.mod` 构建。示例与内部对照项目保留本地替换，独立宿主验证见 §5.4。全量运行需备齐对应 Go 工具链和依赖，SQLite 测试需要 CGO 与 C 编译器。

```sh
./verify.sh --root-only
./verify.sh --workspace
AUTHXLY_PG=1 ./verify.sh --workspace
(cd contrib/fosite && go test -mod=readonly -tags standalone -race -count=1 ./...)
```

[双引擎测试](../internal/providercheck/go.mod)通过本地替换组合当前源码。`--workspace` 还会用当前源码复验两套[退出故障测试](../scripts/testdata/logout_test.go)。核对发布版本的实际依赖与退出行为，请按 §5.2 在独立项目中复验。

带 `AUTHXLY_PG=1` 的命令包含全量检查。[临时主备脚本](../contrib/fosite/run.sh)要求以普通用户运行，PATH 中有 `initdb`、`pg_ctl`、`psql`、`pg_basebackup` 和 `openssl`，本地端口 55439、55440 空闲。默认运行跳过需要临时 PostgreSQL 的用例。

[消融脚本](../scripts/ablation.py)独立于上述流程。`python3 scripts/ablation.py --list` 列出当前用例，`python3 scripts/ablation.py` 在临时副本逐项复跑。它只针对根包和 `resource` 的指定断言，不覆盖完整引擎或外部部署。检查失败时需区分断言失败与构建错误。

核对根模块的[公开 API 快照](../PUBLIC-API.txt)时，在仓库根目录运行以下命令。只比较输出，不覆盖已提交文件。

```sh
{
  GOWORK=off go doc -all .
  for pkg in ./resource ./providertest ./storetest ./storage/memory; do
    printf '\n=== %s ===\n' "$pkg"
    GOWORK=off go doc -all "$pkg"
  done
} | diff -u PUBLIC-API.txt -
```

### 5.2 子模块发布与验证

正式版和候选版分别复验。复查 §5.3 时，脚本从根模块的正式标签读取示例与退出测试，从各适配器的正式标签读取对应的根模块版本。请保留这些本地标签。工作区联调使用当前源码。

1. 对外模块只能依赖可解析的版本，不能依赖本地 `replace` 或占位版本。若多个模块同时变更，按根模块、存储模块、适配器的依赖顺序逐个执行验证和发布。
2. 运行全量验证以准备依赖缓存。执行 `python3 scripts/check_consumer.py`，在临时文件代理中预演本地子模块。临时版本不会上传。
3. 验证通过后发布对应模块的标签。子模块标签带完整目录前缀，例如 `contrib/fosite/vX.Y.Z`。同步 §5.3、[README 安装命令](../README.md#安装与能力范围)和仓库内示例、测试的依赖声明。[`check_consumer.py`](../scripts/check_consumer.py) 从表格前两列读取目录和版本，每个模块只保留一行。缺少或重复版本时检查失败。
4. 执行 `GOPROXY=direct python3 scripts/check_consumer.py --released` 逐个验证根模块和七个子模块。只复验上次维护版更新的两个模块时，追加 `. contrib/fosite`。复查历史安装时，用 `--version vX.Y.Z contrib/fosite` 替代 `--released`，跳过当前版本的退出断言。

### 5.3 正式版本安装验收

2026-12-30，macOS arm64。每个模块使用单独的空 Go 项目，关闭工作区，不复制仓库的 `go.mod`、`go.sum` 或本地替换。使用 `GOPROXY=direct`，允许 Go 复用下载缓存。结果不代表第三方模块代理已同步。

| 模块 | 正式版本 | 标签对应提交 | 外部项目结果 |
|---|---|---|---|
| `github.com/apus-run/authxly` | `v0.1.3` | [cae5822](https://github.com/apus-run/authxly/commit/cae5822275434c44857f19673f7523c84acfd2b0) | Go 1.25.8 编译根包与 `resource`，20 项回归测试通过，无第三方依赖 |
| `storage/db` | `v0.1.0` | [e4a54d2](https://github.com/apus-run/authxly/commit/e4a54d2910923aa6cb5b1530e87384fbef742a46) | 安装、编译通过 |
| `storage/rdb` | `v0.1.0` | `e4a54d2` | 安装、编译通过 |
| `contrib/authnly` | `v0.1.0` | [06cd74a](https://github.com/apus-run/authxly/commit/06cd74a6b82dd43a6552d6e7fad2e72be211cda1) | 安装、编译通过 |
| `contrib/authzly` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/fosite` | `v0.1.3` | [8fc0cbe](https://github.com/apus-run/authxly/commit/8fc0cbec24632698c5a984c523c6247b206779d7) | 安装、编译、机器授权示例、退出故障和扩展端到端测试通过 |
| `contrib/oidcclient` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/zitadel` | `v0.1.1` | [a8dace4](https://github.com/apus-run/authxly/commit/a8dace4d581807584132cd4b72d20a649162d2db) | 安装、编译和退出故障测试通过 |

使用 Go 1.27.5 逐个验收表中八个模块，`go get`、`go test -mod=readonly`、`go mod verify` 和版本核对均通过。此次仅发布根模块和 Fosite，其他六个公开模块沿用原标签。

**维护版回归**　§5.1 的 PostgreSQL 主备全量检查和 Fosite 独立模式竞态测试均通过。发布前用本地文件代理预演，发布后在新的空项目从远端复验。两次解析的根模块和 Fosite 校验和一致。根模块项目用 Go 1.25.8 运行刷新、设备、交换、DPoP 和存储测试。Fosite 项目用 Go 1.27.5 运行 [TestP2RFCExtensionsFositeEndToEnd](../internal/providercheck/rfc_extensions_test.go)，核对刷新范围、设备授权、交换受众和 DPoP 记录时机。两个项目均无本地替换。

**退出故障验收**　两个独立项目分别只安装 [Fosite](../scripts/testdata/fosite/provider_test.go) 或 [ZITADEL](../scripts/testdata/zitadel/provider_test.go)，脚本按各自的 `go.mod` 核对选中的根模块。Fosite 选中本次正式版，ZITADEL 保持其原有依赖。[TestLogoutFailure](../scripts/testdata/logout_test.go) 验证了以下行为。

- 登录查询故障时，退出页和提交确认均返回 503，不重定向、不泄露底层错误、不调用 `EndSession`。服务恢复后原确认仍可使用。
- `EndSession` 失败时返回 503，重复提交确认返回 403。宿主调用两次 `RetryLogout`，仅首次重新执行 `EndSession`。

**已知警告**　Go 在安装 Fosite 时提示 `github.com/dgraph-io/ristretto v1.0.0` 已撤回。`go mod why -m github.com/dgraph-io/ristretto` 显示该依赖由 `github.com/ory/fosite v0.49.0` 引入。[上游撤回说明](https://github.com/dgraph-io/ristretto/blob/v1.0.1/go.mod)指出版本兼容性问题，`v1.0.1` 也已撤回。本次保留上游依赖选择，未给消费方添加 `replace`。升级时需复验 Fosite 的兼容性。

### 5.4 候选版安装验收

根模块与七个公开子模块统一使用 `v0.2.0-rc.2`。子模块的 Git 标签带目录前缀，例如 `storage/db/v0.2.0-rc.2`。版本号取自 Fosite 的根模块依赖。安装命令见 [README](../README.md#安装与能力范围)。

在对应候选版源码根目录执行以下命令。脚本创建独立临时项目，关闭工作区，不复制仓库的模块清单、校验文件或本地替换。

```sh
GOPROXY=direct python3 scripts/check_consumer.py --candidate
```

- 每个公开模块均从空项目执行 `go get`，核对版本选择并执行只读竞态测试和 `go mod verify`。根模块另运行 [storetest](../scripts/testdata/store_test.go)，两个提供方另运行退出故障测试，Fosite 还运行机器授权示例。
- 额外的双引擎宿主只使用公开 API，按[对照项目](../internal/providercheck/go.mod)选取测试依赖。复跑授权、登录、内省、撤销、退出、授权扩展、事务重试和提交结果未知等场景。临时 PostgreSQL 主备用例单独按 §5.1 验证。

**RC.2 远端验收通过**　2026-12-30，macOS arm64。八个附注标签均指向 [`8408a21`](https://github.com/apus-run/authxly/commit/8408a2184ff31cceeee8dc642d2f2a894a7ad827)。通过 `GOPROXY=direct` 下载，每个模块的 Git 来源、版本、源码包及 `go.mod` 的校验和均与发布前预演一致。第三方代理同步时间另行确认。

| 验证环境 | 结果 |
|---|---|
| Go 1.25.8 独立根模块宿主 | `storetest.Run` 七组用例通过，模块列表仅含宿主与根模块 |
| Go 1.27.5 八个独立安装项目 | 版本、模块校验、只读竞态测试、机器授权示例及两套退出故障用例通过 |
| Go 1.27.5 双引擎宿主 | 通过授权、内省、撤销、退出、授权扩展、事务重试和回执丢失等对照测试 |
| 退出修复与存储 | 下载后的根模块通过管理端退出交接及旧标记恢复测试，存储模块分别通过 SQLite 与 miniredis 测试。发布前关闭工作区完成全模块静态检查、竞态、PostgreSQL 主备和 Fosite 独立模式验证 |

RC.1 的历史安装结果见[上一版验收记录](https://github.com/apus-run/authxly/blob/da737d56a82d58d5c6216f80ea9d84bbc3b92975/docs/RELEASE_CANDIDATE.md#54-候选版安装验收)。Fosite 仍有 §5.3 所述的 Ristretto 撤回警告，本次未调整第三方依赖。

### 5.5 旧宿主迁移与回退演练

2026-12-30，macOS arm64，Go 1.27.5。使用 §5.3 的维护版组合和 §5.4 的 RC.2，版本清单分别取自正式版本表及 Fosite 的根模块依赖。复跑时使用对应候选版的测试源码。需要维护版根模块的本地标签、SQLite 所需的 CGO 工具链及 Python 的 `sqlite3` 模块。

```sh
python3 scripts/check_consumer.py --migration
```

[检查脚本](../scripts/migration.py)在临时目录里创建独立 Go 项目。维护版和候选版均关闭工作区，不使用 `replace`。脚本实际编译并核对 Go 选中的模块版本。只有匹配预期接口错误的混装失败才通过检查，下载或环境故障不能算作兼容性结论。

| 组合 | 实测结果 |
|---|---|
| RC 根模块与七个旧子模块分别配对 | Authnly、Authzly 两组可编译。旧 Fosite 依赖旧目录回调，旧 ZITADEL、OIDC 客户端和两个存储模块依赖旧事务接口，五组编译失败 |
| 维护版根模块与七个 RC 子模块分别配对 | 七组均可编译，Go 实际将根模块提升到候选版本，未验证旧根模块能运行新适配器 |
| 旧 Fosite 与 RC 数据库模块 | 数据库依赖提升根模块，旧 Fosite 编译失败 |
| RC Fosite 与旧数据库模块 | Go 同时提升数据库和根模块到候选版本，编译通过 |

共 16 组。可编译仅表示包级构建通过。建议按[旧宿主升级顺序](../tasks/spec-authxly-api-migration.md#旧宿主升级顺序)整组对齐。旧应用只改依赖时，旧目录回调和包级事务调用无法编译。切换到 `ClientRegistry`、`Store.Update` 和显式授权类型后重新构建。两代宿主均通过模块校验、机器授权示例和 ZITADEL 退出故障用例。

**切换与恢复**　[演练宿主](../scripts/testdata/migration/host_test.go)通过 Fosite HTTP 处理器发起 PKCE 授权与换码，使用合成客户端、宿主会话、上游绑定和临时 SQLite 文件。每步停止前一个进程，交接时只读来源分区。按白名单导入两次，逐键比对内容，保留客户端版本、凭据、停用状态、会话阻断、账号绑定、退出任务及原事件回执。旧记忆同意和协议凭据不继承。

| 场景 | 结果 |
|---|---|
| 切换前回退 | 候选试运行未改变试用分区。恢复原宿主时原检查点通过，旧访问、刷新和机器令牌仍有效。已退出及待退出会话仍被阻断 |
| 切换后运行 | 旧访问、刷新、机器令牌内省均不活跃，旧授权码、刷新凭据、设备码和 PAR 均无法兑换。有效会话重新授权成功，禁用主体不能授权。待退出会话只结束一次，后通道任务保留原 ID，事件重投未重复写入业务数据 |
| 写入后恢复 | 原分区不能通过最新检查点。旧二进制改用从最新状态导入的新分区。两代旧凭据均失效，最新撤销和业务写入保留，新会话可以重新授权 |

**退出验收**　RC.1 在管理端撤销后交给旧程序恢复，曾观察到两条不同 ID 的 `session.ended`。RC.2 的隔离预演和远端复验均通过全部六步。管理端撤销后能在交接前查到待办，旧程序恢复后恰好一条完成事件、一次业务效果。即使宿主去重成功，多发事件也会使验收失败。[TestAdminLogoutHandoff](../recovery_test.go) 和 [TestLegacyLogoutMarker](../recovery_test.go) 覆盖宿主失败、重启、重复确认及旧待办。详见 [SPEC §9](SPEC.md#9-撤权与退出)。

脚本只处理固定测试清单和未加密的 SQLite 测试表。它不连接生产系统，也不验证真实网关、跨库切换、密钥轮换、缓存失效或生产流量容量。
