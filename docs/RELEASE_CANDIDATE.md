# Authxly 发布与验收记录

> 根模块和子模块分别打标签。[正式版本表](#53-正式版本安装验收)记录各模块当前验收版本，供 `check_consumer.py --released` 读取。

**基线版本**：v0.1.0 RC（覆盖 P0 M1.1–M1.7.1 + P1 M2.1–M2.5 + P2 M3–M7 + RFC 8628/8693/9126/9449/9101，基于 `docs/SPEC.md`） · **日期**：2026-12-28 · **目标运行时**：Go 1.27.5（根模块兼容 Go 1.25+ 且零外部依赖）

本报告汇总 Authxly 全部交付的自动化验收证据、能力与双引擎支持矩阵、多模块依赖评审、部署迁移与回退方案，以及多模块分阶段发版清单。凡未在真实多节点或外部认证环境执行过的项目均明确标注限制，不作超范围声明。

## 1. §11 核心验收矩阵（A01–A26）

| ID | 验收场景 | 状态 | 自动化测试证据 | 已知限制 / 部署前置条件 |
|---|---|---|---|---|
| A01 | A 完成 OIDC `code` 流程（ID Token 验签 + UserInfo `sub` 一致） | 已覆盖 | `internal/providercheck/compare_test.go`（`TestCompare`）、`provider_test.go` | 需在 Go 1.27.5 宿主机执行 `./verify.sh` 复验 |
| A02 | 纯 OAuth `case.read`（无 ID Token，拒绝身份声明） | 已覆盖 | `internal/providercheck/compare_test.go`（`TestCompare`）、`provider_test.go` | 已同时拒绝纯 OAuth 下的 `profile` 与 `email` |
| A03 | A 后访问 B（单次登录、独立同意与 Grant） | 已覆盖 | `internal/providercheck/sso_test.go`（`TestSSOM14`）、`compare_test.go`（`TestShared`） | 测试使用本地 TLS 客户端，真实浏览器多域需部署联调 |
| A04 | 同一浏览器双标签并发交互 | 已覆盖 | `sso_test.go`、`internal/providercheck/sso_test.go` | 依赖 `__Host-ax_bind` Cookie 在 HTTPS 顶层导航透传 |
| A05 | 强制登录（`prompt=login`）或 `max_age=0` | 已覆盖 | `sso_test.go`、`internal/ssohttp/ssohttp_test.go`、`internal/providercheck/sso_test.go` | 宿主登录页须写入本次事务对应的 `AuthTime`/`AuthInteraction` |
| A06 | `prompt=none` 静默判定 | 已覆盖 | `internal/ssohttp/ssohttp_test.go`、`internal/providercheck/sso_test.go` | 绝不渲染页面，按状态返回 `login_required`/`access_denied`/`consent_required` |
| A07 | 用户拒绝同意 | 已覆盖 | `internal/providercheck/compare_test.go`、`examples/hostui_test.go` | 拒绝后消费待办并返回 `access_denied` 与原 `state`，无 Grant 生成 |
| A08 | 未登记回调或重复参数 | 已覆盖 | `contrib/fosite/provider_test.go`、`internal/providercheck/compare_test.go` | 本地返回 400，禁止 `Location` 跳转与存储副作用 |
| A09 | 客户端版本在确认前变更 | 已覆盖 | `internal/providercheck/compare_test.go` | 依赖 `BeginAccess` 写入并在 `Approve`/`Publish` 复核 `ClientRevision` |
| A10 | 策略拒绝或仅允许部分范围 | 已覆盖 | `contrib/authzly/adapter_test.go`、`contrib/fosite/host_test.go`、`internal/providercheck/compare_test.go` | 区分策略拒绝 `(false, nil)` 与引擎故障 `(false, err)` |
| A11 | 认证、策略或密钥依赖不可用 | 已覆盖 | `provider_test.go`、`recovery_test.go`、`internal/providercheck/services_test.go` | 不放行，后端端点返回脱敏 503，已验证回调返回 `temporarily_unavailable` |
| A12 | 同一 `code` 并发兑换与重用撤权 | 已覆盖 | `storage/memory/memory_test.go`、`storage/db/db_test.go`、`storage/rdb/rdb_test.go`、`contrib/fosite/flow_test.go` | 生产多实例需共用同一关系型数据库或 Redis 实例 |
| A13 | 事务提交失败或结果未知 | 已覆盖 | `recovery_test.go`（`TestCommittedReconciliation`）、`internal/providercheck/compare_test.go` | 调用方遇未知提交结果须先调 `Ledger.Committed` 查证再决策 |
| A14 | 撤权与签发并发 | 已覆盖 | `contrib/fosite/flow_test.go`、`contrib/fosite/revoke_pg_test.go` | 依赖 `Store` 事务序列化；离线 JWT 无法追溯撤回 |
| A15 | 错误资源服务内省查询 | 已覆盖 | `internal/providercheck/services_test.go`、`resource/resource_test.go` | 跨受众一律返回 `{"active":false}`，不披露主体 |
| A16 | 撤销 A 不影响 B | 已覆盖 | `internal/providercheck/services_test.go`、`compare_test.go` | 单枚令牌与单份 Grant 撤销隔离 |
| A17 | 退出当前会话 | 已覆盖 | `sso_test.go`、`internal/ssohttp/ssohttp_test.go`、`internal/providercheck/sso_test.go` | 仅终止当前 `SessionRef`，不影响其他设备，不保证同步清除全部 RP 本地 Cookie |
| A18 | 宿主 `EndSession` 超时/失败 | 已覆盖 | `sso_test.go`、`internal/ssohttp/ssohttp_test.go`、`recovery_test.go` | 保留 `f/<ref>` 与 `logout_pending/<ref>`，由宿主调度 `RetryEndSession` / `RetryLogouts` 幂等重试 |
| A19 | 禁用后恢复账号不复活旧 Grant | 已覆盖 | `internal/providercheck/compare_test.go` | 每次状态变更都会更新 `SubjectRevision` |
| A20 | 跨租户同主体 ID 隔离 | 已覆盖 | `internal/providercheck/compare_test.go`、`examples/multi_issuer_test.go` | 宿主须为每个租户/issuer 分配独立 `Namespace` 与独立密钥 |
| A21 | 分阶段密钥轮换与动态 `KeySet` | 已覆盖 | `keys_test.go`、`contrib/fosite/rotation_test.go`、`internal/providercheck/rotation_test.go` | 生产轮换须遵守预发布 → 切换 → 退役窗口 |
| A22 | 元数据契约与可选端点门控 | 已覆盖 | `contrib/fosite/provider.go`、`contrib/zitadel/provider.go`、`internal/providercheck/p1_m2_test.go`、`rfc_extensions_test.go` | 未启用的可选能力不注册端点且不出现在 discovery |
| A23 | 事件与错误输出脱敏 | 已覆盖 | `recovery_test.go`、`internal/providercheck/hardening_review_test.go` | 宿主日志/追踪仍须遵守 §8 脱敏基线，不记录完整查询串、Cookie、Authorization |
| A24 | 事件消费者故障与重启恢复 | 已覆盖 | `recovery_test.go`（`DrainEvents` / `DeliverEvents`） | 消费者须按 `Event.ID` 去重，保证至少一次投递的幂等性 |
| A25 | 浏览器绑定、CSRF 与同源 `Origin` | 已覆盖 | `internal/ssohttp/ssohttp_test.go`、`examples/hostui_test.go`、`internal/providercheck/sso_test.go` | 生产须启用 HTTPS 与严格 CSP/no-store/no-referrer |
| A26 | 精确过期边界（`now == expires_at` 即失效） | 已覆盖 | `recovery_test.go`、`client_test.go`、`par_test.go`、`dpop_test.go`、`jar_test.go` | 生产多节点须保持 NTP 时钟同步 |

## 2. 扩展能力与双引擎支持矩阵

| 能力 / 端点 | 根模块 / 公共子包 | `contrib/fosite` | `contrib/zitadel` |
|---|---|---|---|
| `OAuth2Provider` / `OIDCProvider` / `Provider` 冻结契约 | `provider.go`、`providertest/` | 支持 | 支持 |
| Authorization Code + PKCE S256 + `iss` + OIDC + UserInfo | `engine.go`、`sso.go` | 支持 | 支持 |
| Introspect / Revoke（按 `ResourceAuth` 开关） | `internal/tokenhttp`、`resource/` | 支持 | 支持 |
| RP-Initiated Logout（按 `EndSession` 开关） | `sso.go`、`internal/ssohttp` | 支持 | 支持 |
| P1：`client_credentials`、`refresh_token` 轮换与重用族、RFC 8252 公共客户端、`ConsentStore`、Back-Channel Logout 1.0 | `client.go`、`refresh.go`、`consent.go`、`backchannel.go` | 支持（`p1_m2_test.go`） | 部分（基础 OIDC/管理/注销） |
| P2 M3–M7：上游 OIDC RP、零依赖 RS 保护、动态 `KeySet`/`ClaimsSource`、动态 `LookupClient`/`ClientAuthenticator` | `keys.go`、`claims.go`、`client.go`、`resource/`、`providertest/`、`contrib/oidcclient` | 支持（`m3_upstream_test.go`） | 依赖 `LookupClient` 前以原生 Storage 为准 |
| 独立机器授权入口 | `AllowService`、`Ledger.PublishService` | `NewService` 仅发布 OAuth 元数据和机器授权，可选内省与撤销 | 未接入 |
| RFC 9449 证明校验（部分支持） | `dpop.go` | 仅 `POST /token` 校验和防重放。签发 Bearer，无密钥绑定，不发布 DPoP 元数据 | 未接入 |
| RFC 8628 设备流 / RFC 8693 令牌交换 / RFC 9126 PAR / RFC 9101 JAR | `device.go`、`exchange.go`、`par.go`、`jar.go` | 支持（`rfc_extensions_test.go`） | 未接入（按需扩展） |
| 安全防线消融验证（`scripts/ablation.py`） | 13/13 KILLED（0 survived, 0 errors） | 覆盖全部核心边界 | 共享根包防线 |

**明确不在当前发布范围（见 `docs/SPEC.md` §12.3）**：独立 SAML 2.0 / CAS 子模块（按实际商业合同触发）、路径前缀型 issuer。

## 3. 模块与依赖评审

| 模块路径 | Go 版本 | 直接外部依赖 | 评审结论 |
|---|---|---|---|
| `github.com/apus-run/authxly`（根模块，含 `resource/`、`providertest/`、`storage/memory/`） | `1.25.0` | **无（仅标准库）** | 通过 `go list -m all` 零依赖门禁；冻结接口无破坏性变更 |
| `storage/db` | `1.27` | `gala/components/db`、`gorm`、`gorm/sqlite` | 复用 Gala DB 基础设施，覆盖 Postgres/MySQL/SQLite |
| `storage/rdb` | `1.27` | `gala/components/rdb`、`miniredis`（测试） | 复用 Gala Redis 基础设施，Lua 原子租约提交 |
| `contrib/authnly` | `1.27.5` | `authnly` | 宿主会话适配，不污染根包 |
| `contrib/authzly` | `1.27.5` | `authzly` | 宿主策略适配，区分拒绝与故障，不污染根包 |
| `contrib/oidcclient` | `1.27.5` | `go-oidc/v3`、`oauth2` | 上游 OIDC RP 适配器与 `(Issuer, Subject)` 显式绑定 |
| `contrib/fosite` | `1.27.5` | `ory/fosite`、`go-jose/v4` 等 | OAuth2/OIDC 与独立机器授权，具体扩展见 §2 |
| `contrib/zitadel` | `1.26.0` | `zitadel/oidc/v3`、`go-jose/v4` | 双引擎对照与 ZITADEL OP 适配 |
| `examples` | `1.27.5` | 本地 `replace` 消费模块 | 仅作示例，不对外发布 tag |
| `internal/providercheck` | `1.27.5` | 本地 `replace` 跨引擎测试模块 | 仅用于仓库内跨引擎回归验证，不对外导出 |

## 4. 部署、迁移与回退要点

1. **存储后端**：生产环境严禁使用 `storage/memory`，使用 `storage/db` 或 `storage/rdb`，按 `authxly.Namespace(authxly.Namespace(rawStore, issuer), tenantID)` 做不可变分区，并在最底层包裹 `authxly.ProtectStore(rawStore, key32)`。
2. **探针与后台任务**：就绪探针挂载 `authxly.ReadyHandler`；后台以受控并发调度 `ledger.Cleanup`、`ledger.DrainEvents` / `ledger.DeliverEvents`、`ledger.RetryLogouts` 与 `ledger.DeliverLogoutJobs`。
3. **三阶段密钥轮换**：预发布新公钥 → 切换签名私钥 → 等待最长 Token TTL + 时钟偏差 + JWKS 缓存期后退役旧公钥。
4. **安全回退**：回退时必须保留撤销屏障（`f/<ref>`、`g/<k>` 的 `Revoked` 标记）与仍在验证窗口内的公钥，严禁通过恢复旧数据库快照复活已撤销授权或已消费授权码。

## 5. 发版前复跑与多模块打 Tag 清单

### 5.1 自动化验收复跑
```sh
# 1. 全量 10 个模块静态检查与竞态测试（宿主机 Go 1.27.5）
./verify.sh

# 2. 若本机已安装 PostgreSQL，补充运行 PG 事务与连接池测试
AUTHXLY_PG=1 ./verify.sh

# 3. 安全防线消融验证（须为 13 killed, 0 survived, 0 errors）
python3 scripts/ablation.py
```

### 5.2 子模块发布与验证

1. `storage/db`、`storage/rdb` 和 `contrib/` 下五个模块对外发布。它们的 `go.mod` 引用根模块的正式版本，Fosite 测试另依赖 `storage/db`。发布模块禁止本地 `replace` 和占位依赖。仅 `examples` 与 `internal/providercheck` 保留本地替换，验证当前工作树内的组合。
2. 在已运行 `./verify.sh` 的机器上执行 `python3 scripts/check_consumer.py`。脚本用临时文件代理打包每个子模块，在仓库外独立加载并编译，执行 Fosite 机器授权示例。消费项目不使用 `replace`，依赖来自本机 Go 下载缓存。临时预览版本不会上传，也不代表远端已发布。
3. 对外发版先发布根模块，再发布存储模块，最后发布依赖它们的适配器。子模块标签使用完整目录前缀，例如 `contrib/fosite/vX.Y.Z`。更新依赖时在对应模块目录用 `GOWORK=off go get 模块路径@已发布版本或提交` 并执行 `go mod tidy`，由 Go 生成版本和校验和。
4. 发布后更新 §5.3 中对应模块的版本、提交和验收结果，同步 [README 安装示例](../README.md#安装与能力范围)与使用该模块的仓库内项目。脚本直接读取表中前两列。每个子模块保留一行，缺失或重复时检查失败。
5. 运行 `GOPROXY=direct python3 scripts/check_consumer.py --released` 验证全部子模块。只验证 Fosite 时追加 `contrib/fosite`。需要复查特定历史版本时，改用 `--version vX.Y.Z contrib/fosite`。不传版本选项时仅预演本地源码。

### 5.3 正式版本安装验收

2026-12-29 在 macOS arm64 完成。每个模块使用单独的空 Go 项目，关闭工作区，不复制仓库的 `go.mod`、`go.sum` 或本地替换。使用 `GOPROXY=direct` 从 Git 源解析版本，允许 Go 复用已下载的依赖。下表不保证第三方模块代理的同步时间。

| 模块 | 正式版本 | 标签对应提交 | 外部项目结果 |
|---|---|---|---|
| `github.com/apus-run/authxly` | `v0.1.1` | [41360c7](https://github.com/apus-run/authxly/commit/41360c7e481bf94fadbb44f8be9434b118cef7b9) | Go 1.25.8 编译根包与 `resource`，无第三方依赖 |
| `storage/db` | `v0.1.0` | [e4a54d2](https://github.com/apus-run/authxly/commit/e4a54d2910923aa6cb5b1530e87384fbef742a46) | 安装、编译通过 |
| `storage/rdb` | `v0.1.0` | `e4a54d2` | 安装、编译通过 |
| `contrib/authnly` | `v0.1.0` | [06cd74a](https://github.com/apus-run/authxly/commit/06cd74a6b82dd43a6552d6e7fad2e72be211cda1) | 安装、编译通过 |
| `contrib/authzly` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/fosite` | `v0.1.1` | [cc51870](https://github.com/apus-run/authxly/commit/cc51870c1433787f1aeec3f781369283309a09f3) | 安装、编译及 `Example_service` 通过，返回 200 和 `Cache-Control: no-store` |
| `contrib/oidcclient` | `v0.1.0` | `06cd74a` | 安装、编译通过 |
| `contrib/zitadel` | `v0.1.0` | `06cd74a` | 安装、编译通过 |

七个子模块使用 Go 1.27.5 验收。脚本在空项目中逐个执行 `go get`、`go test -mod=readonly` 和版本核对，并确认 Fosite 的 `Example_service` 实际运行。

**Fosite 补丁验收**　与此前的 `contrib/fosite/v0.1.0` 相比，独立项目选中的 378 个模块中，只有 Fosite 自身和 `gorm.io/driver/mysql` 的版本变化。该驱动从 `v1.6.0` 升到 `v1.6.1`，`go mod verify` 通过。根模块和其他六个子模块未重新发布。

**已知警告**　Go 在安装 Fosite 时提示 `github.com/dgraph-io/ristretto v1.0.0` 已撤回。`go mod why -m github.com/dgraph-io/ristretto` 显示该依赖由 `github.com/ory/fosite v0.49.0` 引入。[上游撤回说明](https://github.com/dgraph-io/ristretto/blob/v1.0.1/go.mod)指出版本兼容性问题，`v1.0.1` 也已撤回。本次保留上游依赖选择，未给消费方添加 `replace`。升级时需复验 Fosite 的兼容性。

**其他验证**　根模块验证和全量 `AUTHXLY_PG=1 ./verify.sh` 通过，包括静态检查、竞态检测、双引擎流程和 PostgreSQL 主备测试。Fosite 的 `standalone` 模式也通过。四项定向消融在隔离的 Go overlay 中复现了错误的 DPoP 声明、漏注册机器授权、提交结果未知时误报 400，以及撤销时重复访问目录，对应测试均失败，原实现通过。
