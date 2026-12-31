# Authxly 破坏性 API 改版与迁移方案

> **v1.0.0-rc.2 候选版已发布。** 从 rc.1 或 v0.10.x 升级可沿用宿主源码和原存储分区。切换或回退时先停写，交接检查点并核对在途任务。以下 v0.10.0 接口迁移步骤同样适用于从 v0.9.0 升级到 v1.0.0-rc.2。历史接口见对应 Git 标签。参见[独立安装](../docs/RELEASE_CANDIDATE.md#53-正式版本安装验收)及[迁移回退演练](../docs/RELEASE_CANDIDATE.md#55-旧宿主迁移与回退演练)。

## v0.10.0 升级与回退

| v0.9.0 | v0.10.0 |
|---|---|
| `Dependencies` 和独立 `NewInteractions` | 用 `ax.New(ax.Config{...})` 绑定一次实例，再调用 `authority.Interactions()`。`Status`、`Policy`、`Consents`、`ConsentTTL` 归实例，`Browser` 负责 HTTP 交互 |
| Fosite 的静态 Clients、ClientRegistry | `Config.Clients` 接受 `ClientRegistry`。静态列表先经 `ax.NewStaticClients` 校验。空值使用本地目录 |
| `fosite.New(cfg, deps)` | `fosite.New(authority, cfg)`。`cfg` 只含 Secret、Browser 和引擎选项。NewDevices 与 NewLogoutNotifier 使用同一组输入 |
| `Config.Key`、`VerificationKeys`、`Dependencies.KeySet` | `ax.Config.Keys`。静态 RSA 使用 `ax.NewRSAKeySet`，保留旧 kid 和公钥重叠期 |
| `zitadel.NewStorage(base, deps, audience)` | `zitadel.NewStorage(base, authority, browser)`。原生 OP 与实例使用相同 issuer |
| `Client.ID`、`Access`、`Identity`、`Prompt` 的普通字符串 | 使用 [model](../model) 下的具名 ID。会话查询接收 SessionRef 和 SubjectID，结束会话接收 SessionRef，签发回调接收 GrantID。同步修改 map 键类型及使用 any 的外部适配器 |
| `ax.Token`、`ax.Activation`、`ax.Interaction` | `model.Token`、`model.Activation`、`model.Interaction`。事务和队列端口见 [store](../store) |
| `ax.Job`、`ax.Claim`、`ax.QueueQuery` | `store.Job`、`store.Claim`、`store.QueueQuery` |
| `db.New`、`rdb.New`、`kv.New` 单返回值 | 接收 `(*Store, error)` 并处理 `ErrInvalid`。数据库仍显式调用 Migrate |
| `admin.Outbox(ctx)`、`admin.DeliverOrdered`、死信和记录开关 | `outbox := authority.Outbox()`，使用 `Status(ctx)`、`DeliverOrdered`、`DeadLetter`、`Requeue`、`Discard` 和 `SetEventRecording` |
| `Backfill` 和 `Reclaim` | 使用 `authority.Maintenance()` 的会话参与方、退出、回执和阻断记录专用方法。更早布局先按对应版本做离线补齐 |

`Authority.Admin()` 和 `Authority.Worker(cfg)` 复用同一个分区。纯管理宿主仍可用 `NewAdmin(issuer, store)`。`Admin.Clients()` 读取选定目录，外部目录的登记写入应由宿主管理。构造错误不再当作授权拒绝处理。提交结果未知时仍须先查回执。

从 v0.9.0 或 v0.8.0 升级无需转换长期数据。先停止签发、管理写入和旧 Worker，排空在途交互，核对密钥和检查点。新进程只读试用后再接收写入。回退时使用包含最新撤销与回执的同一分区。不要新旧进程混写或回滚到过时备份。旧版自定义存储需按新类型重编译并跑 `storetest.Run`。v0.7.0 及更早版本仍须按下方存储章节进行隔离迁移。

## v0.9.0 升级与回退

同步升级所有使用的模块。`Ledger`、`ClientView` 和签发参数已从根包移除，应用不能引用内部包。

| v0.8.0 | v0.9.0 |
|---|---|
| `Ledger{Store: s, Issuer: issuer}` | `admin, err := ax.NewAdmin(issuer, s)`。管理操作使用有类型的 ID。签发、轮换和换码由提供方完成 |
| `Ledger.DeliverEvents` 和 `Ledger.ConsentStore` | `Admin.DeliverOrdered` 和 `Admin.Consents` |
| `ClientView` 和 `ClientRegistry: admin.Clients()` | `Client`。本地目录可省略，外部目录须显式指定，不能与静态列表混用 |
| HTTP `Interactions` 和 `Prompt` | `FormInteractions` 和 `FormPrompt`。保留 `Bind`、`UI` 和 `FormUI`。可信宿主可改用 [NewInteractions](../interactions.go) |
| `Devices.Approve(ctx, DeviceApproval{...})` | [先查询再提交](../docs/SPEC.md#42-浏览器授权)，提供身份、展示时的 RequestID 和选定范围。Deny 也需要 RequestID |
| `err == ax.ErrDenied` | `ax.IsDenied(err)`。需要诊断原因时使用 `errors.As` |

1. 从 v0.8.0 升级可沿用原数据库和队列，使用相同的 issuer、引擎、命名空间和密钥。自定义存储必须支持在同一事务删除旧交互并写入新 ID，完整保存 `Resume`、登录约束和确认摘要。按[存储契约](../store.go)复测。
2. 为 `/interaction/resume` 预留路由，路径型 issuer 加上原路径前缀。更新中间件和日志脱敏，停止新交互，排空或等待在途登录、确认与恢复链接过期。旧版和新版不可混跑同一分区。
3. 停写并停止 Worker，核对回执，记录检查点。新版先只读核对登记、凭据、会话、同意和任务，再恢复写入。需要回退时同样先排空交互并停写。旧版使用包含最新撤销和回执的原分区，禁止恢复过时快照。
4. 从 v0.7.0 及更早版本升级仍需按下一节隔离迁移并重新授权。`python3 scripts/check_consumer.py --preview` 使用临时测试数据。在候选标签运行 `--candidate` 和 `--migration`，在稳定标签运行 `--released` 和 `--migration`。

## v0.8.0 存储升级与回退

本次是破坏性变更。旧版 SQL 和 Redis 适配器与 v0.8.0 的 KV 接口不兼容，需与根模块一起升级。在标签源码中使用 `GOPROXY=direct python3 scripts/check_consumer.py --released` 验证独立安装。

| 旧接口或数据 | 迁移动作 |
|---|---|
| 自定义 Store | 保留三个事务入口，在 Reader、Tx 中实现 [QueueReader 和 QueueTx](../store/queue.go)。任务和业务改动必须原子提交。回调可能重跑，所有结果每轮重新赋值 |
| 自定义 KV 后端 | 按 [kv.Backend](../storage/kv/kv.go) 接收独立命名空间，实现原生队列选择、入队、租约、删除与到期查询。读集必须覆盖缺失键和观察到的队列条件 |
| SQL | 移除 WithLockKey。新表名只用 ASCII 标识符，最多 48 字符。使用全新表名或独立库，调用 Migrate 创建记录、队列和队列位置表。旧表不会原地转换 |
| Redis | 移除 WithLockTTL、ErrLockLost。使用新前缀和相同的命名空间划分。快照失效处理 ErrConflict，回执不明处理 ErrCommitUnknown |
| 迁移队列 | 旧 work/event、work/end、bcl、work/dead 对应 events、sessions、notifications、dead。按有效队首到队尾排序重建，保留事件 ID、通知 ID、重试次数和下一次执行时间。不得直接把计数器当作任务导入 |

1. 停止所有签发、管理写入和 Worker。等待在途确认完成，记录检查点与一致性备份，核对未完成的业务效果和任务。不能确认的租约、重放窗口或待办必须先处理。禁止新旧版本同时写入。
2. 向新分区导入客户端配置与安全纪元、密钥资料、主体状态、会话屏障、绑定、幂等回执、归档与未完成任务。加密和自定义前缀须通过宿主的受控导出再导入。按事件标识、任务数、顺序和过期信息逐项核对，空库试运行后再切流。
3. 仓库采用重新授权方案。旧授权、令牌、待确认交互、设备和记忆同意均不继承，旧 expiry 堆与授权索引不导入。重新评估会话参与方，保留仍需通知的记录。宿主已有登录会话可按当前策略复核。
4. 试用分区未接收实际写入时可退回冻结的旧分区。一旦新版本承接写入，必须再次停写，将最新长期状态、撤权、回执与队列交接到新的旧版恢复分区，核对检查点后重新授权。不能覆盖最新撤权或复活旧凭据。
5. [验收脚本](../scripts/migration.py)仅处理固定清单、无加密、单命名空间的临时 SQLite 文件。旧版尚在租用或延期的条目要求先排空。回退演练拒绝新库中的死信、延期和未释放任务。生产系统必须为具体后端实现等价的导出、转换、逐项核对和失败处置。

## v0.7.0 升级与回退

同步将所有使用的模块升级到 v0.7.0。旧 Fosite 依赖 PublishExchange 的布尔返回值，与新版根模块不兼容。使用 `GOPROXY=direct python3 scripts/check_consumer.py --released` 验证独立安装。

| 调用方 | 调整 |
|---|---|
| Fosite 和自定义令牌交换 | 同步升级根模块及 Fosite。移除 TokenExchangeDecision.Act。向 ExchangeIssue 传入已验证的 SubjectTokenHash，存在委托时还要传 ActorTokenHash。检查 err 和 result.Issued，使用实际的 IssuedAt 和 ExpiresAt。只保存摘要 |
| 归属与策略 | 策略可使用 SourceExpiresAt 和 ChainDepth。MaxChainDepth 默认 3，直接使用账本时传入与端点一致的上限。资源服务只把最外层 act 用作当前委托身份 |
| 客户端目录 | 保存本地登记时继续传上次读取的 Revision。批量吊销用 `admin.RevokeClientGrants(ctx, id)`。外部目录可提供稳定的 SecurityEpoch，停用、切换 Public 或永久吊销时必须更换。省略纪元保留按版本失效的旧行为 |
| 自定义存储 | 保留 Grant.Parent、Grant.SecurityEpoch 和机器凭据的 Token.SecurityEpoch。实现同快照按 SessionRef 分页。向内置队列写入时复用 ax.AppendEvent，遵循同分区的事件记录设置 |
| 上游登录 | 给 oidcclient 使用专用分区，并周期性调用 Client.Cleanup。自定义 HTTPClient 仍由宿主设置超时 |

**从 v0.6.x 升级**　内置 KV 表可以沿用。停止旧签发进程和调度器后核对一致性备份，整组切换。旧读端无法识别新父链，混跑期间无法保证级联撤销。旧换发凭据没有父记录，继续按原 TTL 失效。若原期限过长，主动撤销。旧客户端和旧凭据缺少纪元时使用原 Revision。v0.6.0 单侧观测包装的兼容性限制仍见下节。

旧的会话参与方 sp 记录没有期限。首次更新时由会话授权索引重建期限。对已盘点但没有新活动的记录，停止写入后可按会话引用调用 `ledger.Backfill(ctx, "sp", ref)`，先排空未完成的旧设备批准。旧上游状态和已停止写入的 e/logout 冗余标记没有全量扫描入口，须由宿主按分区清单离线处理。等待旧状态全部过期，核对退出待办、屏障和回执后再清除对应冗余行，保留 f/ 与归档。新凭据的撤销和消费状态保存在授权与令牌记录内。

**回退到 v0.6.x**　先停止新写入，核对客户端配置、密钥、主体、待办和会话阻断。对新换发的所有凭据等到过期，或按客户端等归属条件查出新换发授权并逐个显式撤销。只撤销祖先不足以阻止旧版使用后代。旧版不读取 SecurityEpoch，按原版本规则校验，普通配置变更也可能使既有凭据失效。旧服务仍会写事件，且不会自动登记上游 state 到期时间。重新启用新版前需再次盘点这些记录。无法核清时改用下文的隔离分区与重新授权方案。

## v0.6.1 升级与回退

从 v0.6.0 升级可沿用原分区，不需要改表、重建索引或重新授权。首次从更早版本升级时，仍需完成下文的 v0.6.0 迁移。

1. 检查宿主回调。Run 允许不同队列并发运行，失败默认继续。依赖旧错误退出行为时配置 StopOnError。需要串行处理时使用 RunOnce。不要同时启动新旧调度器处理同一条队列。
2. 同库注册表可以独立增减 Observer.Store。命名空间、加密和自定义包装仍须让 provider 与 Admin 复用同一实例。切换前后检查访问令牌、刷新、机器令牌及已记住的同意。
3. 退回 v0.6.0 时先停 Worker，等待在途回调完成。新版本的通知仍使用原队列和任务标识，附带可选租约及重试信息。旧调度器可能提前重试，宿主须按原标识去重。已丢弃的死信无法恢复。
4. **旧版包装限制**　v0.6.0 仍按实例判断目录。恢复旧版时需复核当时的包装组合，旧版单侧包装产生的记录与修复后新建的本地授权可能无法同时通过旧版校验。回退前分别验证两类记录，必要时对受影响的客户端重新授权。不要恢复过期的整库备份。

## v0.6.0 接入与回退

运行 `GOPROXY=direct python3 scripts/check_consumer.py --released` 验证独立宿主。同步升级根模块、存储和所用适配器。新旧版本使用不同数据分区。

| 旧接口 | 改造方式 |
|---|---|
| `Reader.Get`、`Tx.Set/Delete` | 授权、凭据、交互使用 [Reader 和 Tx](../store.go) 的具名方法。回执等辅助数据改用 `r.State().Get`、`tx.StateTx().Set/Delete` |
| 自定义后端 | 使用 [kv.Backend](../storage/kv/kv.go) 接入原始读写，或直接实现含 DeleteExpired 的领域 Store。后者需在同一事务中维护状态、归属索引和事件。用 `storetest.Run(t, fresh)` 提供独立实例工厂 |
| `ax.Namespace`、`ax.ProtectStore` | 从根模块导入 `storage/kv`，使用 `kv.Namespace` 和 `kv.Protect`。先完成分区和加密，再用 Observer 包装。原生领域后端自行管理隔离和加密 |
| `Ledger.Code`、`Ledger.Token`、`Ledger.InspectToken` | 分别使用 `CodeGrant` 和 `InspectAccessToken`。权限判断使用令牌实际范围，授权码快照只用于恢复协议数据 |

1. 冻结旧写入和 Worker，按 §7 核对检查点、长期状态与待办。启用 DPoP 时先等待证明接受窗口结束并清理旧重放记录。演练脚本拒绝直接搬运含重放记录的分区。
2. 只向空分区交接经核对的长期状态。旧授权、令牌、交互、刷新族和过期索引不搬运。新库的 `grant/`、`token/`、`interaction/`、`family/`、`current/`、`owner/` 和 `expiry/` 由 KV 适配器独占。旧库的 Backfill 不能转换这些记录。
3. 试切未写入时可回到冻结旧分区。新分区承接写入后，先冻结并核对新增回执、撤权与待办，按 §7 反向导入新的恢复分区。演练脚本对所有旧版保守拒绝延期和死信，先处理完再回退。恢复后重新授权。

## v0.5.0 接入与回退

1. 按[旧宿主升级顺序](#旧宿主升级顺序)将根模块和已使用的子模块一起升级到 v0.5.0。v0.4.0 的示例宿主可沿用分组配置。新能力见[版本验收](../docs/RELEASE_CANDIDATE.md#v050-功能验收)。
2. 对事件投递选择调度方式。Worker 会把失败事件移至队尾，允许后来的事件先完成。业务依赖严格顺序时使用 Ledger.DeliverEvents。禁止两个调度器混用同一队列。切换或回退前冻结工作，核对 work/event/、work/dead/、回执和未过期租约，死信须先处理或单独封存。旧代码不识别延期字段和死信。演练脚本会在写入回退分区前检查这两种状态并拒绝导入。生产迁移工具需要对实际存储执行等价核对。
3. 启用远程签名时先发布验证公钥，再切换活跃密钥。ZITADEL 账本模式配置 Dependencies.KeySet 后接管签名与 JWKS。保留旧验证公钥，按[签名约定](../docs/SPEC.md#71-接入-kms)验证故障恢复。
4. 增加路径会改变 issuer 标识。为新 issuer 使用新命名空间，逐个更新 RP 发现地址、资源端配置、表单 action、上游账号绑定和路由。不能把相同主机名视作同一租户，也不能将旧凭据直接搬入新分区。
5. 使用 Observer 时，v0.6.0 和更早版本的 HTTP、Admin 与本地目录必须复用同一份包装后的存储。日志和指标回调保持短小，避免把业务数据写入标签。

## 1. 先决定如何切换

**推荐按租户暂停协议写入，换用新命名空间，旧凭据失效，保留经复核仍有效的宿主会话。** 同一 issuer 下若不能按可信路由隔离租户，整个 issuer 一起切换。新旧进程使用独立部署和存储分区。任何时刻，每个租户只允许一个版本处理线上请求。

**阅读顺序**　开发者先看[改造阶段](#2-破坏范围与交付顺序)和[旧入口替换表](#6-旧入口替换表)，运维与发布负责人直接看[数据交接和回退](#7-数据交接切流与回退)及[验收与发布](#8-验收与发布)。

| 使用方 | 切换后的动作 |
|---|---|
| 浏览器和 RP | 旧交互、授权码、同意记录失效。重新发起授权，宿主会话仍有效且满足认证要求时可免输凭据。需要确认时，静默请求返回交互所需的协议错误 |
| API 和机器客户端 | 旧不透明令牌内省为不活跃。清掉资源端正向缓存，机器客户端用仍有效的客户端凭据重新申请 |
| 刷新、离线和设备客户端 | 旧刷新凭据不能续期，设备重新配对。上线前通知用户和运维，安排离线设备重新接入窗口 |
| 存储和运维 | 升级全部直接实现旧接口的模块，迁移长期数据，交接待办。保留旧库只读副本用于核对 |

切换不会自动注销 RP 自己的会话，也不能令已发出的自包含 ID Token 立即失效。保留仍需验证的旧公钥，按 RP 本地策略处理已有会话。

**不适用条件**　如果业务不能接受离线终端重新授权，暂停该租户切换，另做离线导入评审。只有能证明实际范围、受众、有效期、授权归属、刷新族与轮换关系、使用状态和撤销状态的记录才有资格导入。旧版部分令牌没有保存降权结果，不能从原授权推回实际权限。若连短暂停写也不能接受，应另立在线迁移项目，解决跨版本单次消费和撤销传播。首版不做双写或旧库兜底读取。

## 2. 破坏范围与交付顺序

根模块仅依赖标准库，子模块按需引入。`v0.1.x` 维护线保持现有契约。开发分支用 `go.work` 联调，发布模块独立安装时关闭工作区。升级前核对[公开接口快照](../PUBLIC-API.txt)、[接口契约](../contract_test.go)及宿主编译结果。

| 阶段 | 本次安排 | 验收要求 |
|---|---|---|
| 1 授权与客户端 | 纳入 | 强类型授权、统一目录与显式授权类型白名单。令牌实际范围、受众、版本及撤销按[工作区用例](../docs/RELEASE_CANDIDATE.md#12-第一阶段工作区验收)核对 |
| 2 存储 | 纳入 | [存储契约](../docs/RELEASE_CANDIDATE.md#13-第二阶段存储验收)覆盖所有内置实现和包装。双引擎在回滚重试及提交结果未知时符合交付规则 |
| 3 交互与策略 | v0.3.0 | [统一交互和部分授权](../docs/RELEASE_CANDIDATE.md#14-第三阶段交互验收)覆盖宿主页面、策略裁剪、实际范围、登录恢复与认证事实 |
| 4 HTTP 与管理 | v0.4.0 | 按名称注册端点中间件。管理与任务独立装配，保留低层 Ledger |
| 5 发布与切换 | 按发布版本验收 | 盘点宿主入口、模块版本和租户分区，确认迁移负责人及中断窗口。完成正式版独立安装、切换前回退及切换后恢复演练 |

## 3. 授权和客户端各有一个权威来源

### 3.1 将授权事实从协议快照中分离

维护版的 [Ledger](../internal/ledger/engine.go) 负责绑定和状态转换，[Fosite](../contrib/fosite/code.go) 还需从私有快照还原主体、受众和范围。改版后核心持有下表字段，适配器附加数据仅保存协议重建所需信息。适配器不得用快照覆盖核心授权。

| 记录 | 必有数据 | 生命周期 |
|---|---|---|
| 用户授权 | 授权 ID、主体、会话引用、客户端 ID、目标受众、授予范围、授权类型、主体与客户端版本 | 批准时创建，关联的刷新族仍存续时必须能按授权 ID 撤销 |
| 刷新族 | 族 ID、授权 ID、原范围上限、当前凭据标识、离线规则、绝对到期时间、撤销状态 | 轮换不延长绝对寿命。使用记录和撤销依据保留至相关凭据全部失效 |
| 访问令牌 | 授权 ID、可选族 ID、实际受众、实际范围、到期时间 | 内省、UserInfo、交换都读取本记录。缩小一枚令牌的范围不改变兄弟令牌或刷新族 |
| 机器令牌 | 客户端 ID、客户端版本、受众、范围、到期时间 | 独立于用户授权，不伪造主体和会话 |
| 待交互请求 | 交互 ID、客户端版本、请求范围、目标、已验证回调、浏览器绑定、开始时间 | 登录恢复沿用原始期限。批准、拒绝、到期互斥 |

ID 使用不同的 Go 命名类型。发布交换令牌等多参数操作改用具名输入结构，自 v0.9.0 起签发方法仅由协议适配器调用，见[调用约定](../docs/SPEC.md#61-授权事实与协议数据)。每次签发只确定一个实际受众。授权码兑换、令牌写入、状态变更及对应事件同事务提交。机密客户端的授权类型白名单也约束机器授权、设备授权和令牌交换，启用宿主策略不会自动给每个客户端开通这些能力。清理短期记录后，撤销仍须生效。迁移时保留[刷新回归](../refresh_test.go)与[交换回归](../exchange_test.go)作为迁移对照。

### 3.2 客户端目录

```go
type ClientRegistry interface {
	Client(ctx context.Context, id ClientID) (Client, error)
	VerifySecret(ctx context.Context, id ClientID, secret string) error
}
```

`Client` 统一保存 ID、不可复用的版本、启用状态、认证方式、`GrantTypes`、`Scopes`、`Audiences`、`RedirectURIs`、`LogoutRedirectURIs` 和 `BackChannelLogoutURI`。查询返回独立副本，不能返回密钥或哈希。公共客户端不验证密钥，仍遵守相应流程的 PKCE 和凭据归属约束。机密客户端必须配置验证器。空授权类型列表拒绝登记，既有客户端按实际使用显式补齐，不能默认开启所有已装配的流程。

每个实例只注入一个目录。静态配置、账本目录、宿主目录分别实现它。需要混合来源时，宿主在目录内显式决定归属。命中但停用、配置字段为空、版本失效或查询失败时，库不得再查另一份配置。ZITADEL 的原生客户端查询由相同目录生成，静态目录含公共客户端时构造失败，宿主目录在查询时检查认证方式。

| 场景 | 迁移后规则 |
|---|---|
| 授权与令牌 | 同时满足实例启用、客户端白名单、目标受众、范围与策略。v0.7.0 起已激活授权按安全纪元与当前登记校验。未完成的交互仍核对版本 |
| 退出回跳 | 只接受当前登记中完全匹配的 HTTPS 地址。确认提交时复查，地址撤下时继续本地退出，丢弃回跳及其 state。目录故障时不向外重定向 |
| 后通道通知 | 按登记的客户端 ID 读取最新通知地址。客户端停用或明确无地址时跳过并记录结果，查询故障保留任务。不得把通知发送到旧静态地址 |
| 发现文档 | 由提供方已启用且可投递的后通道能力决定。动态目录不要求枚举全部客户端 |

维护版的[退出回跳](../internal/ssohttp/ssohttp.go)、[后通道通知](../contrib/fosite/logout.go)与[发现配置](../contrib/fosite/provider.go)查询来源不同。旧宿主迁移时按客户端 ID 合并三处配置。若同一 ID 存在不同密钥验证器、回跳地址或通知地址，先由目录负责人裁决，禁止自动取并集。

对外部目录，宿主在事务外读取版本。核心只在本地事务中比较版本和撤权记录。要求变更与签发严格串行的部署须共用事务存储，或在变更时暂停该客户端签发并同步本地版本。单次远程查询无法提供跨库原子性。

## 4. 存储改为闭包事务

从 v0.6.0 起，闭包参数使用 [Reader 和 Tx](../store.go) 的领域操作。旧实现的字节读写可放在 [kv.Backend](../storage/kv/kv.go) 下，v0.8.0 起内置后端需要切换到新的物理布局。

```go
type Store interface {
    View(context.Context, func(Reader) error) error
    Update(context.Context, func(Tx) error) error
    DeleteExpired(context.Context, time.Time, int) (int, error)
}
```

维护版的包级 `Update` 只执行一次回调，后端没有获得重跑业务逻辑的入口。新接口把提交、回滚和冲突重试交给存储。内置后端采用读集复验与短提交阶段。接口变化本身没有吞吐承诺。

- `View` 提供同一逻辑快照。[Redis View](../storage/rdb/rdb.go) 复核读集版本，快照失效时丢弃结果并返回冲突。读回调只调用一次。
- `Update` 允许重复执行回调。只有后端能证明整次尝试未提交且冲突来自并发写入时，才允许有界重试。业务拒绝、调用者版本过期、上下文取消和提交结果未知均不得自动重试。存储没有重试能力时直接返回冲突。
- 事务内只使用传入的 `Tx`。每次尝试重新读版本、期限、撤销状态和单次消费记录。事务必须能读到本次写入。禁止将事务对象带出回调，需要保留的字节切片须取得独立副本。命名空间与加密包装须把相同约束传给底层。
- 逐一审查现有 `issued`、`rotated`、`out` 等闭包外变量。每轮重置候选结果，避免把上次尝试的成功值带进下一轮。`Update` 返回错误时清空候选结果。不要在回调内追加外部切片、发送 HTTP、执行宿主策略、触发观察回调或投递事件。
- 宿主查询和签名准备放在事务外。需要可靠执行的操作以稳定事件 ID 在事务内入队，提交后再交付。结果未知时先核对幂等回执。ZITADEL 原生签名和网络交付仍可能晚于提交，不能用 HTTP 状态推断授权码可再次使用。

### 错误与重试

| 结果 | 调用方动作 |
|---|---|
| `ErrInvalid` | 输入或配置不合法，修正后再调用。启动配置错误直接终止装配 |
| `ErrNotFound` | 单项查询未找到。对外仍按协议处理，未知令牌内省只返回 `active=false`，撤销保持幂等 |
| `ErrDenied` 或策略明确拒绝 | 不交付凭据。内部拒绝原因只供宿主审计 |
| `ErrConflict` | 提交前提已变化，重新读取状态。客户端登记版本冲突不得自动覆盖 |
| `ErrCommitUnknown` | 优先于其他匹配错误。返回 503，不自动重放签发，不发出成功通知 |
| 依赖故障、超时、取消 | 保留可诊断的内部原因，外部响应脱敏。已验证的授权回调保留原 state，令牌服务故障返回 503 |

## 5. 宿主交互与部分授权

[公共接口](../interaction.go)和[宿主示例](../examples/hostui.go)是第三阶段的迁移入口。复用已有的 `[]string` 范围类型。UI 工厂返回路径和处理器，路径由宿主指定。无需自行拼接 ZITADEL 的授权回调。浏览器绑定、范围和记忆同意规则见 [SPEC §4.2](../docs/SPEC.md#42-浏览器授权)。

## 6. 旧入口替换表

### 第三阶段必改项

本表记录升级到 v0.3.0 的变化。从 `v0.2.0` 升级时保留当前登记版本、授权类型及存储实现。参考[旧宿主](../scripts/testdata/migration/v020.go)和[v0.3.0 宿主](https://github.com/apus-run/authxly/blob/v0.3.0/scripts/testdata/migration/current.go)。停止旧交互并重新发起授权，不能让两个版本处理同一待确认请求。

| v0.2.0 入口 | v0.3.0 迁移动作 |
|---|---|
| `Dependencies.BeginLogin`、`Consent`、`/authorize/resume`、`/approve` | 配置 `UI = FormUI(path, render)`。若自定义表单协议，先 `Bind`，GET 调 `Get`，登录成功后以同源 POST 调 `Resume`，确认页显式提交所选范围或调用 `Deny`。记忆同意改为显式选择。设备确认继续单独处理 |
| ZITADEL 的 `InspectLogin`、`CompleteLogin`、`Inspect`、`Confirm`、`Deny` 和 `Storage.Browser` | 使用相同 UI。使用账本时传 `zitadel.New(p, nil)`，由库绑定请求并构造回调。其他原生 OP 仍使用自有登录处理器 |
| `LoginRequest` 与上游登录 | `oidcclient.BeginLogin()` 接收 `Prompt`。上游回调完成账号绑定并建立会话，再读取原提示并提交恢复表单 |
| 自定义 `Policy.Allow` | 现有布尔函数可直接用 `PolicyFunc` 包装。自定义策略实现 `Decide` 并返回 `Decision`。检查已有令牌时使用 `Check`。可信会话可提供 `ACR`、`AMR` |
| 直接签发授权码 | 部分授权使用 `Ledger.ApproveScopes`。原 `Approve` 保留整组批准语义 |

### v0.2.0 必改项

| 旧入口 | 迁移动作 |
|---|---|
| `fosite.Client`、`ClientView`、`LookupClient`、`AuthenticateClient` | 按 §3 合并元数据和凭据验证。静态登记使用 `StaticClient{Client, Secret}`，登记版本和允许的授权类型必须显式指定 |
| `Ledger` 的授权、设备及令牌操作 | 按 [SPEC §6.1](../docs/SPEC.md#61-授权事实与协议数据) 迁移到具名输入和类型化授权。旧协议快照不能替代实际范围 |
| `Store.Get/Set/Delete/BeginTx`、包级 `Update`、`Tx.Commit/Rollback` | 单键读取可用 `authxly.Get`，多键读取改用一次 `Store.View`，写入改用 `Store.Update`。存储实现负责事务边界，按 §4 复查回调 |
| `Namespace`、`ProtectStore`、`UpdateOnce` | v0.6 起按上表迁移 KV 包装，UpdateOnce 仍在根包。去重保护同库提交，回调不得产生外部副作用 |

### 旧宿主升级顺序

1. 在宿主副本记录 `GOWORK=off go list -m all` 的实际结果，保留可重新部署的旧二进制、模块锁定文件和分区检查点。维护线的八个版本见[维护版清单](../docs/RELEASE_CANDIDATE.md#54-维护版迁移基线)。
2. 在一次依赖更新中指定所有已使用的 Authxly 模块。下面是完整正式版组合，宿主可删除未使用的子模块。只升级单个适配器也可能隐式提升根模块版本。
3. 按上表改造调用方。动态目录的最小差异见[旧宿主](../scripts/testdata/migration/legacy.go)和[新版宿主](../scripts/testdata/migration/current.go)。静态客户端按照[机器授权示例](../examples/service_test.go)显式登记允许的授权类型。不要用 `replace` 强压旧根模块。
4. 在宿主关闭工作区执行下面的检查，核对实际选中的版本、程序编译和业务测试。切换前按 §7 交接长期数据，不能只替换二进制。

```sh
export GOWORK=off
version=v1.0.0-rc.2
base=github.com/apus-run/authxly
go get "$base@$version" "$base/storage/db@$version" "$base/storage/rdb@$version" \
  "$base/contrib/authnly@$version" "$base/contrib/authzly@$version" \
  "$base/contrib/oidcclient@$version" "$base/contrib/fosite@$version" "$base/contrib/zitadel@$version"
# 完成调用方迁移后执行
go mod tidy
go list -m all
go mod verify
go test -mod=readonly -race ./...
```

### 第四阶段必改项

本阶段调整 Go 调用方式，保留现有存储接口。构造函数均返回 `(http.Handler, error)`，宿主直接挂载。按租户传入相同的签发方和已隔离的存储，管理与后台任务均可独立于 HTTP 进程运行。

| v0.3.0 入口 | v0.4.0 |
|---|---|
| `Provider`、`Routes`、`Decorator`、`NewDecorated` | 传入 `func(ax.Endpoint, http.Handler) http.Handler`，如 `fosite.New(cfg, deps, audit, limit)`。首个中间件位于最外层。测试请求真实路由 |
| `fosite.NewService(cfg, deps)` | [ServiceConfig](../examples/service_test.go) 只接收机器授权配置。把 AllowService 移到 Allow，另可配置 ResourceAuth 和 DPoP |
| 登录、同意、策略、退出和 GrantIssued | 移至 `deps.Browser`。单独提供 Login、Status、EndSession，移除 SessionSource 和 SessionEnder |
| 混合授权、令牌服务 | `deps.Tokens` 接收 AllowService、ResourceAuth 和 Refresh。Device、Exchange、PAR、JAR、DPoP 移至 `deps.Extensions`。ZITADEL 账本模式拒绝不支持的扩展，密钥由原生 OP 配置 |
| Profile、ReadProfile、ClaimsSource | `deps.Claims` 接收单个 ClaimsSource，可用 `ax.ReadProfile(fn)` 适配标准资料，用 `ax.ChainClaims` 合并扩展字段 |
| 设备批准与后通道通知 | `fosite.NewDevices(cfg, deps)` 提供 Lookup、Approve 和 Deny。`fosite.NewLogoutNotifier(cfg, deps, client)` 返回可交给 Worker 的回调 |
| 客户端登记、授权撤销、会话和主体管理 | `admin, err := ax.NewAdmin(issuer, store)`。本地目录使用 `admin.Clients()`。外部目录仍由宿主管理。自建引擎可继续使用 Ledger 执行协议状态转换 |
| DrainEvents、RetryEndSession | 使用固定 issuer 的 DeliverEvents 和 RetryLogout。也可通过 `admin.Worker(cfg)` 装配调度器 |

**管理操作**　按授权、刷新族、会话或主体选择 `RevokeGrant`、`RevokeFamily`、`RevokeSession` 或 `RevokeSubject`，分别传入 GrantID、FamilyID、SessionRef、SubjectID。管理端撤销会话后先记录阻断和待办。宿主结束原会话成功后才记录完成事件。

**任务调度**　已有调度器调用 RunOnce 并检查计数和错误。常驻方式由宿主调用 Run，取消上下文即可停止。v0.6.1 的默认失败处理见[升级与回退](#v061-升级与回退)。消费者按事件 ID 去重，回调须支持取消。导入旧数据时先核对 issuer 和队列归属。详见[执行语义](../docs/SPEC.md#10-事件与恢复)。

**独立预演**　在仓库根目录运行 `python3 scripts/check_consumer.py --preview`。脚本在临时文件代理中统一模块版本，关闭工作区且不使用本地替换。它不会推送标签或连接生产数据。只演练升级可追加 `--migration`。

## 7. 数据交接、切流与回退

### 7.1 分区清单

现有 `Store` 没有全量扫描接口。运维须先从宿主目录、数据库导出或一致性备份取得清单，按 issuer、租户、引擎和角色分别核对。无法列全长期状态的租户不切换。以下前缀用于定位旧数据，禁止将旧库整库复制成新版活动库。

| 数据 | 处理与核对 |
|---|---|
| 客户端、凭据、主体状态 | 核对 `client/`、`csec/`、`subject/` 与外部目录。保留停用状态、版本和凭据有效期。不能迁用的凭据先安排轮换。演练报告只记数量和差异，不输出密钥 |
| 宿主会话与撤销 | 保留可解析的会话引用、主体禁用记录、`f/` 阻断及归档依据。先处理未结束会话。缺少可信状态时要求重新认证。旧记忆同意不继承 |
| 上游账号与协议状态 | 保留 [StoreLinker](../contrib/oidcclient/linker.go) 的 `link/` 映射，按上游 issuer 和 subject 核对。废弃 `up/` 一次性状态，重新发起未完成的上游登录 |
| 交互、授权、令牌 | 新分区从空状态开始。旧授权码、刷新族、访问令牌、设备码、PAR 和退出确认停止受理。旧分区只留作审计，不作为在线查询后备 |
| 回放防护与回执 | 保留尚在有效期内的防重放记录和消费回执，或等待相应有效窗口结束。若旧部署使用加密或命名空间包装，按原配置读取、按新配置重写并回读验证 |
| 消息与退出工作 | 清点 `work/event/`、`work/end/`、`logout/`、`logout_pending/`、`sp/` 和 `bcl/`。旧任务优先排空。未完成项以原事件 ID 和原会话引用交接，保留参与方关系及去重记录。不得让两代宿主调度器同时领取同一批工作 |

**退出待办兼容性**　维护版和 RC.1 的管理端撤销可能只有 `logout/` 和 `work/end/`，且已提前写入 `session.ended`。同时清点两种待办标记及队列，并向宿主复核会话。原任务可排空时优先排空。需跨代重投时保留原 ID，对同一个管理端退出操作还须按租户、issuer、不可复用的会话引用和事件类型去重，详见 [SPEC §9](../docs/SPEC.md#9-撤权与退出)。

### 7.2 单租户执行顺序

1. **预演。** 在隔离副本安装目标模块组合，生成旧、新目录差异和交接清单。验证备份可读，记录旧路由、签名公钥、分区和恢复检查点。挑选能覆盖浏览器、机器与设备客户端的试点。
2. **停写。** 网关暂停该租户的新请求，等待在途请求结束。暂停事件生产与外部登记变更，排空可完成的旧任务，停止旧版后台任务，等待租约结束。记录最终检查点并在库外保存，撤去旧进程写权限。
3. **导入。** 在新分区幂等导入长期状态。生产工具须支持只读预演、按分区重跑和输出差异清单。核对每类记录数量、版本、主体绑定、回执和未完成任务 ID 集合。任何停用、阻断或账号绑定差异都阻止放行。对不能交接的待办逐项解决，不能只比较总数。
4. **试切。** 先用隔离测试身份验证新路由、回调和声明。切换网关、资源端内省地址与后台任务的分区配置，清除旧缓存。确认不存在可重新接受旧令牌的节点后，开放租户流量并启动新版后台任务。
5. **观察。** 核对旧令牌失效、新授权可用、退出成功、待办积压和错误率。若出现授权扩大、已撤销对象恢复、重复签发或状态核对不一致，立即停止该租户的签发和后续批次。保留旧分区直到审计和恢复窗口结束。

### 7.3 回退边界

| 边界 | 操作 |
|---|---|
| 新版本尚未接收真实流量、执行真实外部副作用或使旧凭据失效 | 停止新实例，确认新分区未产生业务提交，恢复旧路由和唯一写入者。按旧检查点核对，恢复旧版后台任务 |
| 已宣布旧凭据失效，或新版本已经接受业务写入、执行外部副作用 | 禁止直接切回旧分区或恢复旧备份。先停写并封存两边的检查点，优先修复新版本。必须退回旧二进制时，使用全新分区，重新交接最新撤销、绑定和待办状态，再次要求重新授权。不能证明完整性时保持停写 |

## 8. 验收与发布

### 两个公开验收入口

| 入口 | 必须证明 | 不能证明 |
|---|---|---|
| 独立 Go 宿主 | 在关闭工作区、无本地替换的空项目分别装配两个引擎。共用一个交互页面，验证授权、内省、撤销、退出、事件和失败语义 | 真实浏览器与代理组合、线上流量容量、存储故障切换 |
| `storetest.Run` | 第三方仅用公开接口验证读一致性、事务内写后读、回滚、取消、并发创建唯一成功、冲突重试、提交不明不重放、命名空间隔离 | 引擎协议行为、生产拓扑可靠性、租户间吞吐 |

独立宿主以[双引擎对照](../internal/providercheck/compare_test.go)、[登录退出](../internal/providercheck/sso_test.go)和[授权扩展](../internal/providercheck/rfc_extensions_test.go)为行为基线。保留 [A01–A26](../docs/RELEASE_CANDIDATE.md#1-核心验收矩阵) 的实际覆盖和引擎差异。新增用例按以下结果判定。

- 同一客户端只在宿主目录中登记。授权、退出回跳和后通道通知均使用该登记。清空地址、停用客户端、版本变化及目录故障均不回退过时地址。
- 验证授权类型、受众与范围约束。核对刷新降权后的内省、UserInfo 和交换，旧批准不得跨客户端安全纪元继续使用。按引擎能力验证登录恢复、浏览器绑定、CSRF、重复提交和待确认期间撤权。
- 用 [storetest](../storetest/suite.go) 检查事务一致性。首次尝试回滚后重新读取状态，验证没有残留结果。双引擎分别模拟重试成功和实际提交后回执丢失，核对 HTTP 响应、持久化结果、授权通知和事件数量。
- 切换演练分别验证仍有效、已退出和待退出三类宿主会话。证明旧凭据不会因回退重新生效，原事件只产生一次业务效果。

### 演练结果与复跑

开发分支执行 `python3 scripts/check_consumer.py --preview`，正式版在对应标签执行 `GOPROXY=direct python3 scripts/check_consumer.py --migration`。v0.8.0、v0.9.0、v0.10.0、v0.10.1、v0.10.2 和 v1.0.0-rc.1 升级至 rc.2 时各在同一份 SQLite 数据库试运行和回退，旧宿主复核新版撤销、会话阻断和一次性退出效果。脚本关闭工作区，不使用本地替换。维护线至 v0.7.0 的八套宿主均使用隔离分区。迁移时按旧队列有效范围重建新队列，核对重复导入结果，写入后回退必须用最新状态建立恢复分区。结果、依赖条件和边界见[验收记录 §5.5](../docs/RELEASE_CANDIDATE.md#55-旧宿主迁移与回退演练)。演练仅操作临时测试数据。生产环境必须单独确认数据清单、密钥、检查点和切流授权。

### 模块发布顺序

1. 保持现有模块路径，采用同一破坏性次版本系列。一个宿主构建中统一选择同一代根模块，不依赖两个同路径版本在同一进程共存。先发布根模块，含 `resource`、`storage/kv`、`storage/memory` 和 `storetest`。
2. 更新 `storage/db` 和 `storage/rdb` 的事务实现。更新 `contrib/oidcclient` 的状态与账号存储，核对 `contrib/authnly` 与 `contrib/authzly` 的现有接口。随后更新 `contrib/fosite` 和 `contrib/zitadel`。每个公开子模块独立打标签并引用可解析的依赖版本。
3. 最后迁移 `examples` 和 `internal/providercheck` 的装配与依赖引用。保留其本地测试用途。使用[独立安装脚本](../scripts/check_consumer.py)的 `--candidate`（候选版）或 `--released`（稳定版）选项复验各模块、两个引擎、静态与外部目录及存储契约。
4. 使用 `--migration` 复验维护版、v0.2.0、v0.3.0、v0.4.0、v0.5.0、v0.6.0、v0.6.1、v0.7.0、v0.8.0 和 v0.9.0 分别与目标版本的混装、宿主升级及回退。确认远端标签和校验和与预演相符，向消费方提供整组锁定版本、升级说明和回退边界。

## 9. 取舍与后续范围

| 选项 | 决定与代价 |
|---|---|
| HTTP 组合 | 统一使用 http.Handler，按端点名注入中间件。直接覆盖旧 Provider 方法的宿主需调整包装方式 |
| 先替换所有数据库锁 | 先用现有锁兑现事务契约。等价实现通过后比较单租户与多租户的吞吐、尾延迟、锁等待、冲突次数和队列热点。更换接口不会消除共享队尾竞争 |
| 在同一版本加入所有协议能力 | 本次记录实际目标受众、授权类型与范围。多资源请求、完整 MFA 升级、JWT 访问令牌、内省缓存及内省扩展声明分别立项，各自验证路由、撤销时效和互操作成本 |
