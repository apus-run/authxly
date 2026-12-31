# 依赖与冻结检查

根模块只用 Go 标准库。七个发布子模块各自维护可独立安装的 go.mod 和 go.sum。示例与双引擎验证宿主仅在仓库中使用，可以引用同一源码树的模块。

## 检查范畴

```sh
python3 scripts/test_dependencies.py
python3 scripts/dependencies.py
go run scripts/public_api.go | diff -u PUBLIC-API.txt -
```

[依赖检查](../scripts/dependencies.py)使用工作区工具链，逐个关闭工作区，核对模块清单、替换目标、排除项和 Authxly 版本。每个项目运行 `go mod tidy -diff`、`go mod verify` 和包含测试的 `go list -deps`。按模块路径和版本去重后，在空目录查询 `go list -m -retracted`。任何入选版本被撤回、查询结果缺失或重复都会导致失败。离线检查也拒绝清单及实际依赖图中选用 Ristretto v1.0.0 和 v1.0.1。

- 使用 `--offline` 只检查已缓存的模块和本地约束。输出明确标记跳过的远端查询。发布前还须完成在线检查。
- 清单覆盖当前平台和默认构建标签实际参与编译的依赖。不同平台、构建标签和后续上游撤回可能改变结果。
- [公开接口快照](../PUBLIC-API.txt)检查八个公开模块的导出类型。签名不变仍需验证旧宿主、迁移、回退、后端一致性和重试语义。

## Fosite 与 Ristretto

v0.10.2 移除了撤回例外。[Fosite v0.49.0 的清单](https://github.com/ory/fosite/blob/v0.49.0/go.mod)仍要求 `github.com/dgraph-io/ristretto v1.0.0`。[JWKS 缓存](https://github.com/ory/fosite/blob/v0.49.0/client_authentication_jwks_strategy.go)依赖泛型 API。上游撤回了 v1.0.0、v1.0.1，v0.2.0 不提供相同接口，[v2 的模块路径](https://github.com/dgraph-io/ristretto/blob/c75fa173e92b/go.mod)带有 `/v2`。

适配器、示例和双引擎宿主在原模块路径上统一选择 `v1.0.2-0.20241022202106-25f8c5655365`，对应[上游提交 25f8c5655365](https://github.com/dgraph-io/ristretto/blob/25f8c5655365b88a75f9efe16af161a50f44e299/go.mod)。这是 Go 校验过的[伪版本](https://go.dev/ref/mod#pseudo-versions)，保留泛型接口。它的版本顺序高于 Fosite 声明的下限，外部宿主无需额外指定版本或替换模块。`go mod graph` 仍会显示 Fosite 对旧版的要求。用 `go list` 核对实际选择。

在 `contrib/fosite` 目录中执行下列命令。预期版本与上述伪版本一致，`Retracted` 与 `Replace` 均为空。

```sh
GOWORK=off go mod why -m github.com/dgraph-io/ristretto
GOWORK=off go list -mod=readonly -m -retracted -json github.com/dgraph-io/ristretto
GOWORK=off go test -race -count=3 -run '^TestJWKSCacheRefresh$' .
GOWORK=off go test -race -count=1 -v -timeout=65m ../../scripts/testdata/jwks_soak_test.go
```

[短测](../contrib/fosite/jwks_cache_test.go)检查命中及强制刷新。[小时测试](../scripts/testdata/jwks_soak_test.go)使用同一个 Fosite 取钥器，每轮并发读取四次，每 60 轮强制刷新，核对返回的 key ID 和实际 HTTP 请求数。仓库根目录运行 `python3 scripts/check_consumer.py --preview` 时，独立 Fosite 和双引擎宿主也会核对选版。

该提交没有独立的正式版本标签。后续 Fosite 若采用受维护的 v2 路径或其他缓存实现，先移除三个项目的旧路径约束，再核对独立安装、缓存刷新、远程签名及旧宿主兼容性。不要在原路径直接退回非泛型版本。
