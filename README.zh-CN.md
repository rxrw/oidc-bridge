# OIDC Bridge · 中文指南

[English](README.md) · 一个容器连接一个标准 OIDC 身份提供方和多个应用。最初为 Pocket ID 开发，不依赖其专用 API。支持逐应用授权和账号绑定，非自动开户。

| Mode | 通过 OIDC 后的动作 |
|---|---|
| gate | 只允许访问上游，应用自己的登录仍保留。不会模拟用户，不发送身份头。 |
| metabase | 使用预配置账户请求 POST /api/session，绑定 Metabase 会话；DELETE /api/session 同时退出桥接。 |

## 单容器管理
启动参数按顺序传入只读配置文件路径：管理端、应用一、应用二等。管理端使用独立 OIDC 客户端，Mode 为 gate，Backend 填 http://unused.invalid（请求由内置页面处理）。每个域名唯一，共用 Issuer、IssuerDial 和 DNS。各应用保持独立客户端、凭据和会话表，但同一进程共享故障与信任边界。反代必须保留 Host，转到同一个私网 8080 端口。挂载仅运行用户可写的 /state，持久化暂停列表。暂停只阻止新的桥接登录，不会关闭应用或撤销会话。增删应用需调整配置并重建容器。

## 单应用部署

1. 使用 Go 1.27.3 和 Docker，运行 `make image`。跨平台设置 ARCH=arm64 或 amd64；Linux 可设置 CA=/etc/ssl/certs/ca-certificates.crt。仅二进制和公共根证书进入镜像。
2. 在 OIDC 身份提供方注册机密客户端，启用 PKCE S256，回调精确设置为 Site + /_pocket/callback，只允许目标用户。使用稳定的 sub 作为 Owner，不凭邮箱匹配。
3. 复制 config.example.json 到仓库外，替换占位符，限制为服务 UID 可读 (0600)。Issuer 必须与发现文档完全一致（可带路径），Site、Backend 为不含尾斜杠的 origin；Site 和 Issuer 必须为 HTTPS。metabase 模式另填 Username、Password；使用最小权限账户。可选 DNS 为容器内部解析器 host:port，IssuerDial 为内部 TLS 代理 host:port，仍校验原始证书和签发者。
4. 设置 BRIDGE_CONFIG 绝对路径、BRIDGE_UID 和 BRIDGE_GID（非 root）、BRIDGE_NETWORK（已有私网）、BRIDGE_ALIAS（唯一名称）。本地构建时设置 BRIDGE_IMAGE=oidc-bridge:local，默认拉取 GHCR 镜像。执行 `docker compose -p bridge-app up -d`。容器应能访问上游、发现文档、令牌及公钥端点。
5. HTTPS 反代保留 Host 和 Origin，全部路径转到唯一别名的 8080 端口，禁止客户端直连后端。保持原网络访问限制，避免记录回调查询串。切换前检查未认证 HTML 跳转、API 401、错误回调 403，再做真实浏览器登录和退出验收。回滚先恢复原路由，再停新容器。

## 边界

- OIDC 授权码、PKCE、一次性 state、nonce、签名、issuer、audience、有效期及指定 sub 校验。登录后返回首页。会话保存在内存中，最长两小时，重启失效；不支持多副本或 IdP 即时撤销。POST /_pocket/logout 仅退出代理，不注销 IdP 或应用。
- 仅针对浏览器。非 GET/HEAD 需要同源 Origin。gate 保留应用授权头，不能用来向信任任意请求头的后端证明身份。不要直接替换 webhook、SDK、MCP 或机器 API 的入口。
- 新增应用自动登录时实现 adapter.go 中的 adapter，补齐配置校验、实例选择、凭据隔离、Cookie 绑定和退出测试。不能把 gate 视为应用单点登录。
- `make test` 使用临时密钥和模拟端点，不需要真实账户。生产上线还须验证实际 IdP 和上游版本。

## Dify / RAGFlow 控制台

使用独立浏览器域名，不要覆盖现有 API、MCP 或应用发布入口。两种模式均在独立的私有配置里填写 Username（本地邮箱）和 Password（原始密码），Backend 指向同时提供页面和 API 的内部反向代理，而非单独的 API 容器。仅在受信私网或 TLS 上使用。不得记录 Cookie、Authorization 和请求体。

- Mode=dify：按 1.20.0 的控制台协议提交 Base64 密码（不是加密）。绑定 access_token 和 refresh_token，保留前端可读的 csrf_token，支持 __Host- 前缀。POST /console/api/refresh-token 成功后轮换绑定，不延长桥接的两小时有效期。应用应使用 host-only Cookie 和同源 API。
- Mode=ragflow：按 v1.0.0 普通用户协议向 /api/v1/auth/login 提交 RSA 加密的 Base64 密码。ragflow-public.pem 是该版本前端公开公钥，部署前与目标版本核对，不使用私钥。浏览器允许 JS 和 localStorage；仅写入占位标识，授权头在代理内注入 /api/v1/ 和 /v1/。不支持管理端、依赖真实前端 token 的扩展或独立 SDK。上游没有提供续期协议；失效后退出桥接并重新登录。
- 应用原生 POST 退出同时销毁桥接会话。上线前单独验证真实 Passkey、当前用户、刷新页面、Dify 令牌轮换、RAGFlow 数据集和退出后 API 401。自动测试使用模拟服务，不等于线上验收。

机器接口兼容（仅沿用上游鉴权）：无浏览器 Origin、Sec-Fetch-Site 和桥接会话时，Dify /mcp/server/ 路径、带 app- Bearer 的 /v1/、RAGFlow 带 ragflow- Bearer 的 /api/v1/ 原样转交上游核验，不附带浏览器 Cookie 或桥接身份。MCP URL 按密钥保护，不记录路径。部署前确保原网络白名单和上游鉴权有效。

### SkillHub (native session handoff)
Set Mode to `skillhub` and pin both the Pocket ID Owner and the existing local UserID.
Interactive HTML GET / without SESSION, /login and /_pocket/login start owner SSO.
Use /login?local=1 for the local UI. API, CLI, health, asset and device paths retain
native authentication. This is not a perimeter access gate. The adapter requests
CSRF protection, logs in only after OIDC verification and checks /api/v1/auth/me
before handing the browser a native session. SkillHub owns expiry and logout;
signing out of SkillHub does not sign out of the identity provider.

### Unified panel
Tabler Core 1.4.0 (MIT, ui/LICENSE-Tabler), embedded locally. Run with the
admin gate config first and one config per application. Mount private writable
/state and a dedicated random 32-byte binary key read-only at /run/bridge.key
to enable additional bindings. Back up the key separately from grants.enc.
Use a separate vault per issuer/deployment; never repoint an existing host or
change issuer with old grants. Only the admin gate owner manages bindings.
Authorize the exact OIDC sub for that application and an existing local login.
Blank passwords require first-use verification by that subject. Never assign
aliases of privileged accounts. Revoking removes bridge sessions, not external
tokens or SkillHub sessions. Keep native endpoint protection in place.

## 管理面板与扩展
管理端 Owner 只能由配置指定。使用 openssl rand 32 生成二进制密钥文件，不要写入仓库。首次自绑需要管理员预先授权 sub 并指定本地用户名；密码留空时由用户首次登录填写。站点、上游及客户端仍通过文件管理。每个实例只信任一个签发者，切换签发者或复用域名必须启用全新状态目录和密钥，防止身份混淆。完整挂载示例见英文首页。
身份端通过标准发现协议接入；应用端在 connectors.go 注册编译期插件，修改后重新构建，不支持热加载。提交 PR 自动测试和交叉编译，主分支和 v 开头标签通过后发布 amd64、arm64 镜像。生产建议固定摘要。
