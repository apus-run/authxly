# 依赖与冻结检查

根模块只用 Go 标准库。七个发布子模块各自维护可独立安装的 go.mod 和 go.sum。示例与双引擎验证宿主仅在仓库中使用，可以引用同一源码树的模块。

## 检查范畴

```sh
python3 scripts/test_dependencies.py
python3 scripts/dependencies.py
go run scripts/public_api.go | diff -u PUBLIC-API.txt -
```

[依赖检查](../scripts/dependencies.py)使用工作区工具链，逐个关闭工作区，核对模块清单、替换目标、排除项和 Authxly 版本。每个项目运行 `go mod tidy -diff`、`go mod verify` 和包含测试的 `go list -deps`。按模块路径和版本去重后，在空目录查询 `go list -m -retracted`。出现未批准的撤回版本时检查失败，缺失结果也会失败。

- 使用 `--offline` 只检查已缓存的模块和本地约束。输出明确标记跳过的远端查询。发布前还须完成在线检查。
- 清单覆盖当前平台和默认构建标签实际参与编译的依赖。不同平台、构建标签和后续上游撤回可能改变结果。
- [公开接口快照](../PUBLIC-API.txt)检查八个公开模块的导出类型。签名不变仍需验证旧宿主、迁移、回退、后端一致性和重试语义。

## Ristretto 例外

[上游撤回记录](https://github.com/dgraph-io/ristretto/blob/v1.0.1/go.mod)列出了 v1.0.0、v1.0.1。当前 [Fosite v0.49.0 的清单](https://github.com/ory/fosite/blob/v0.49.0/go.mod)依赖 Ristretto v1.0.0，[JWKS 缓存实现](https://github.com/ory/fosite/blob/v0.49.0/client_authentication_jwks_strategy.go)使用了泛型 Cache 与 Config。直接回退到旧版非泛型 API 无法满足该接口，v2 使用不同的模块路径。

唯一批准项为 `github.com/dgraph-io/ristretto@v1.0.0`，仅限 `contrib/fosite`、`examples` 和 `internal/providercheck` 中选择 Fosite v0.49.0 的间接依赖。不得增加直接依赖或使用 replace 隐藏撤回。消费方仍可能收到 Go 的撤回提示。可在 `contrib/fosite` 下执行以下命令检查依赖链。

```sh
GOWORK=off go mod why -m github.com/dgraph-io/ristretto
GOWORK=off go list -m -retracted -json github.com/dgraph-io/ristretto
```

升级 Fosite 前检查上游正式版引用的缓存 API，确认新依赖图已移除撤回项后删除例外。复跑设备、令牌、JWKS、密钥轮换、远程签名和旧宿主接入测试。若新版本仍依赖撤回项，需要重新审查，不能自动沿用本次例外。
