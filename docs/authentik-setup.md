# Authentik 配置说明（外部独立实例接入指南）

本文档说明如何将外部独立部署的 **Authentik（2026.8+）** 接入 `LockerBackend`，实现完整的 OIDC PKCE 登录、权限组映射、Back-Channel Logout 会话踢出，以及用户启停/删号/改组实时同步。

> 若使用 `compose.authentik.yaml` 启动本地一体化内置 Authentik，仓库已通过 [deploy/authentik/blueprints/locker.yaml](../deploy/authentik/blueprints/locker.yaml) 自动初始化相关配置，无需手动执行以下步骤。

---

## 1. 集成机制概览

`LockerBackend` 与 Authentik 之间有三条集成链路：

| 链路 | 方向 | 作用 |
|---|---|---|
| **OIDC PKCE + Core API** | `backend` → `Authentik` | 登录换票、刷新令牌同步、通过 `/api/v3/core/users/` 查询用户详情与回填 `authentik_pk` |
| **Back-Channel Logout** | `Authentik` → `backend` | 用户在 Authentik 主动登出或管理员终止某设备会话时，按 `sid` 精准吊销对应本地设备 JWT（`POST /api/auth/backchannel-logout`） |
| **Event Webhook** | `Authentik` → `backend` | 管理员在 Authentik 停用、启用、删除用户或修改群组成员时，实时同步本地 `users.status`、`role` 与 `groups_json`（`POST /api/auth/authentik-webhook`） |

---

## 2. 创建群组、OAuth2 Provider 与 Application

### 2.1 创建用户群组（Directory → Groups）
- **管理员群组**：例如 `locker-admins`（需与后端 `.env` 中 `AUTHENTIK_ADMIN_GROUPS` 一致），加入需要进入 `/steward` 管理台的管理员账号。
- **普通成员群组**：例如 `members` 或 `maker-members`，用于在门锁管理台给普通成员分配对应门锁的开锁权限。

### 2.2 创建 OAuth2/OpenID Provider（Applications → Providers → Create）
选择 **OAuth2/OpenID Provider**，关键参数如下：

- **Client type**：`Confidential`（前端走 PKCE 跳转，后端 `/api/auth/sso-exchange` 使用 `client_id` + `client_secret` 完成换票）
- **Authorization flow**：`default-provider-authorization-implicit-consent`（或按需选择显式授权流）
- **Invalidation flow**：`default-provider-invalidation-flow`
- **Redirect URIs / Origins**：填写控制台回调地址，例如 `https://locker.example.com/callback`（或开发环境的正则 `^http://(localhost|127\.0\.0\.1)(:[0-9]+)?/.*$`）
- **Signing Key**：选择一个有效的非对称签名证书（如 `authentik Self-signed Certificate`）
- **Scopes（Property Mappings）**：务必包含以下默认 Scope：
  - `openid`
  - `email`
  - `profile`
  - `entitlements`
  - `offline_access`（用于支持本地 `refresh` 时同步 Authentik 最新状态）
- **Logout method**：选择 **`Back-channel`**
- **Logout URI**：填写 **Authentik worker 容器可直接访问到的后端地址**：
  - 独立容器部署（与 `locker` 不在同一个 Podman/Docker 网络，走宿主机映射端口）：
    ```text
    http://host.containers.internal:48401/api/auth/backchannel-logout
    ```
  - 同一 Compose 网络：
    ```text
    http://backend:8080/api/auth/backchannel-logout
    ```

### 2.3 创建 Application（Applications → Applications → Create）
- **Name**：例如 `Smart Locker`（或 `门锁`）
- **Slug**：例如 `locker`（决定 OIDC Issuer 地址：`https://<authentik-domain>/application/o/locker/`）
- **Provider**：绑定上一步创建的 OAuth2 Provider
- 按需在 **Policy / Group / User Bindings** 中限制可访问该应用的用户群组。

---

## 3. 创建 Authentik API Token

后端需要调用 Authentik Core API（`/api/v3/core/users/`）校验并同步用户状态：

1. 进入 Authentik **Directory → Tokens and App passwords → Create**（或使用服务账号创建 Token）。
2. **Intent**：`API Token`。
3. 绑定具有读取用户与群组权限的账号（如管理员或具备核心用户只读权限的服务账号）。
4. 复制生成的 Token，填入后端 `.env` 的 `AUTHENTIK_API_TOKEN`。

---

## 4. 配置用户同步 Webhook

Webhook 既可用仓库提供的脚本一键幂等配置，也可以在 Authentik 管理后台手动创建。

### 方式 A：使用脚本自动配置（推荐）

先在后端 `.env` 中配置好 `AUTHENTIK_API_TOKEN`、`AUTHENTIK_WEBHOOK_SECRET`（建议用 `openssl rand -hex 32` 生成）及 `AUTHENTIK_ISSUER`/`AUTHENTIK_CLIENT_ID`，然后运行 [scripts/setup-authentik-webhook.py](../scripts/setup-authentik-webhook.py)：

```bash
python3 scripts/setup-authentik-webhook.py \
  --api-base http://127.0.0.1:48400 \
  --webhook-url http://host.containers.internal:48401/api/auth/authentik-webhook \
  --backchannel-logout-url http://host.containers.internal:48401/api/auth/backchannel-logout
```

常用参数说明：

| 参数 | 是否必填 | 默认来源 | 说明 |
|---|---|---|---|
| `--webhook-url` | 必填 | 无 | Authentik worker 可达的后端 `/api/auth/authentik-webhook` 地址 |
| `--api-base` | 选填 | `.env` 中的 `AUTHENTIK_API_BASE_URL` 或 `AUTHENTIK_ISSUER` 的 origin | Authentik API 根地址 |
| `--api-token` | 选填 | `.env` 中的 `AUTHENTIK_API_TOKEN` | Authentik API Bearer Token |
| `--webhook-secret` | 选填 | `.env` 中的 `AUTHENTIK_WEBHOOK_SECRET` | 写入请求头 `X-Authentik-Webhook-Secret`，须与后端一致 |
| `--destination-group` | 选填 | `authentik Admins` | 通知规则目标群组（该群组内至少须有 1 名成员） |
| `--backchannel-logout-url` | 选填 | 不修改 Provider | 传入后会同步将对应 OAuth2 Provider 设为 `backchannel` 并更新 `logout_uri` |
| `--client-id` | 选填 | `.env` 中的 `AUTHENTIK_CLIENT_ID` | 配合 `--backchannel-logout-url` 定位目标 Provider |
| `--insecure` | 选填 | 关闭 | 跳过 Authentik 自签名 HTTPS 证书校验 |
| `--dry-run` | 选填 | 关闭 | 仅打印将要执行的操作，不实际修改 Authentik |

---

### 方式 B：在 Authentik 管理后台手动配置

#### Step 1：创建两条 Notification Mapping（Customization → Property Mappings → Notification Mapping）

1. **`locker-webhook-body`**：
   ```python
   ev = notification.event
   model = ev.context.get("model", {})
   action = str(ev.action)
   uid = None
   if not model.get("pk") and action in ("user_write", "user_offboarded"):
       uid = (ev.user or {}).get("uid")
   return {
       "action": action,
       "modelName": model.get("model_name", ""),
       "pk": model.get("pk"),
       "uid": uid,
       "name": model.get("name"),
       "changes": ev.context.get("changes"),
   }
   ```
2. **`locker-webhook-headers`**：
   ```python
   return {'X-Authentik-Webhook-Secret': '<与后端 .env 中 AUTHENTIK_WEBHOOK_SECRET 相同的值>'}
   ```

#### Step 2：创建 Notification Transport（Events → Notification Transports → Create）
- **Name**：`locker-webhook-transport`
- **Mode**：`Webhook (generic)`
- **Webhook URL**：`http://host.containers.internal:48401/api/auth/authentik-webhook`（按实际网络填写可达地址）
- **Webhook Mapping (Body)**：`locker-webhook-body`
- **Webhook Mapping (Headers)**：`locker-webhook-headers`
- **Send once**：**勾选开启**（避免同组有多名管理员时重复推送）

#### Step 3：创建 6 条 Event Matcher Policy（Customization → Policies → Create → Event Matcher Policy）

| 策略名称 | Action | App | Model |
|---|---|---|---|
| `locker-match-core-model-updated` | `model_updated` | 留空 | `authentik_core.user` |
| `locker-match-core-model-deleted` | `model_deleted` | 留空 | `authentik_core.user` |
| `locker-match-group-model-updated` | `model_updated` | 留空 | `authentik_core.group` |
| `locker-match-group-model-deleted` | `model_deleted` | 留空 | `authentik_core.group` |
| `locker-match-user-write` | `user_write` | 留空 | 留空 |
| `locker-match-user-offboarded` | `user_offboarded` | 留空 | 留空 |

> **重要**：后台修改用户或群组产生的 `model_updated` / `model_deleted` 事件，`event.app` 为 `authentik.events.middleware` 而不是 `authentik.core`。因此上表中 **App 必须留空**，通过 **Model** 字段过滤 `authentik_core.user` 与 `authentik_core.group`。

#### Step 4：创建 Notification Rule 并绑定策略（Events → Notification Rules → Create）
- **Name**：`locker-user-sync-rule`
- **Transports**：选中 `locker-webhook-transport`
- **Severity**：`Notice`
- **Group**（API 字段 `destination_group`）：选择 **`authentik Admins`**（并确认该组内至少包含 1 个用户，否则 Authentik 不会触发发送）
- 创建后进入规则详情页 **Policy Bindings**，将 Step 3 的 6 条策略全部绑定到该规则（`order` 0~5，规则引擎默认为 `ANY`，命中任意一条即发送 Webhook）。

---

## 5. 后端 `.env` 配置核对

在仓库根目录 `.env` 中确认以下字段（修改 `VITE_*` 或 `AUTHENTIK_CLIENT_ID` 后需重建 `backend` 镜像）：

```dotenv
# OIDC Issuer（通常以 / 结尾，须与 Authentik Provider 详情页一致）
AUTHENTIK_ISSUER=https://auth.example.com/application/o/locker/
AUTHENTIK_CLIENT_ID=locker-client-id
AUTHENTIK_CLIENT_SECRET=locker-client-secret

# Core API 令牌与 Webhook 密钥
AUTHENTIK_API_TOKEN=<Authentik API Token>
AUTHENTIK_ADMIN_GROUPS=locker-admins
AUTHENTIK_WEBHOOK_SECRET=<与 locker-webhook-headers 中一致的随机密钥>

# 前端登录跳转地址（构建期注入）
VITE_AUTHENTIK_AUTHORIZE_URL=https://auth.example.com/application/o/authorize/

# 可选：若后端访问 Authentik 需要走内网地址而 Issuer 填的是公网域名
# AUTHENTIK_DISCOVERY_URL=http://authentik-server:9000/application/o/locker/.well-known/openid-configuration
# AUTHENTIK_API_BASE_URL=http://authentik-server:9000

# 可选：限制允许调用 backchannel-logout 与 authentik-webhook 的来源 IP（逗号分隔，留空不限制）
# BACKCHANNEL_LOGOUT_ALLOWED_IPS=
```

---

## 6. 常见问题与验证

### 6.1 容器内代理导致 `502 Bad Gateway`
若宿主机（如 `~/.profile`）设置了 `http_proxy` / `https_proxy`，Podman/Docker 默认可能会把代理环境变量注入容器，而 `no_proxy` 通常不包含 `host.containers.internal` 或容器服务名（`broker`、`backend`、`authentik-server`），导致回调直接被代理拦截返回 `502`。

- 本仓库的 [compose.yaml](../compose.yaml) 与 [compose.authentik.yaml](../compose.authentik.yaml) 已显式设置字面量 `no_proxy` / `NO_PROXY`（注意 `podman-compose` 对复杂的 `${VAR:-...}` 嵌套或后缀展开支持有限，建议直接写字面量列表）。
- 若 Authentik 为**独立 Compose 部署**，请在 Authentik 的 `compose.yml` 中为 `server` 与 `worker` 同样加上：
  ```yaml
  environment:
    no_proxy: localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,host.containers.internal
    NO_PROXY: localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,host.containers.internal
  ```
- 重建 `authentik` 容器后，可用以下命令验证从 `authentik_worker` 直接可达后端：
  ```bash
  podman exec authentik_worker_1 python3 -c \
    'import urllib.request; print(urllib.request.urlopen("http://host.containers.internal:48401/healthz", timeout=5).read().decode())'
  ```

### 6.2 端到端验证方法
1. 在门禁控制台用测试账号登录一次，确认其已出现在管理台“用户管理”列表中（状态为 `active`）。
2. 在 Authentik 后台停用该测试账号（取消勾选 `Is active`）。
3. 预期结果（通常 1~3 秒内生效）：
   - `authentik_worker` 日志中 `notification_transport` 与 `send_backchannel_logout_request` 均执行成功（`exc: null`）。
   - 门禁管理台“审计日志”中出现 `authentik_webhook`（`model_updated`）成功记录。
   - 测试账号在本地“用户管理”中立即变为 `disabled`，在线设备会话被登出，继续请求业务接口返回 `401`/`403`。
