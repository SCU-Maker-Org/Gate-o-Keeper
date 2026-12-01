# LockerBackend

智能门锁后端服务（Rust + Axum + SQLx 异步 SQLite + Redis + EMQX MQTTS + Authentik OIDC）。

设计规范见 [docs/design.md](docs/design.md)，外部 Authentik 完整配置步骤见 [docs/authentik-setup.md](docs/authentik-setup.md)。

## 目录结构

- `src/`：Rust 后端源码（`Axum` HTTP API、`SQLx` SQLite 异步层、`Redis` 防重放/JWT 吊销/互斥锁、`rumqttc` MQTTS 客户端、异步审计落库与定期清理）
- `frontend/`：前端控制台（Vue 3 + TypeScript + Vite，构建后由 Rust Axum 服务直接同源托管）
- `tools/dummy-adapter/`：硬件门锁适配器模拟器（HTTP 注册审批 + MQTTS mTLS + QoS 2 开锁响应与密钥轮换）
- `migrations/`：SQLite 数据库迁移脚本（WAL 模式）
- `deploy/emqx/`：EMQX 5.8 配置模板（8883 MQTTS mTLS + HTTP Auth/ACL 回调 + `$SYS` 上下线事件）
- `deploy/authentik/blueprints/`：Authentik OIDC Blueprint 参考模板（初始化 `locker-admins` / `maker-members` 群组、`locker` OIDC 应用、Back-Channel Logout 与用户同步 Webhook）
- `scripts/gen-certs.sh`：生成私有根 CA、Broker 服务端证书、后端客户端证书与示例 Adapter 客户端证书
- `compose.yaml` / `Containerfile`：核心编排配置（仅包含 `redis`、`broker`、`backend`，默认对接外部已有 Authentik）
- `compose.authentik.yaml`：可选叠加编排文件（用于在本地额外拉起 `authentik-db`、`authentik-server`、`authentik-worker`）

## 快速启动（对接已有 Authentik）

1. 生成 MQTTS 证书（私有 CA + 服务端 + 客户端 mTLS 证书）并初始化 `.deploy/` 数据目录：

```bash
mkdir -p .deploy/data .deploy/redis .deploy/emqx
./scripts/gen-certs.sh ./.deploy/cert
```

2. 准备 `.env` 环境变量（仓库提供两套模板：日常部署直接复制精简版 `.env.example`，未配置项自动走默认值；如需调整端口、证书路径或内部密钥等高级参数，可参考完整版 [.env.full.example](.env.full.example)）：

```bash
cp .env.example .env
```

重点确认以下项（修改 `VITE_*` 或 `AUTHENTIK_CLIENT_ID` 构建参数后需加 `--build` 重建 `backend` 镜像）：
- `JWT_SECRET`
- `AUTHENTIK_ISSUER` / `AUTHENTIK_CLIENT_ID` / `AUTHENTIK_CLIENT_SECRET` / `AUTHENTIK_API_TOKEN` / `AUTHENTIK_WEBHOOK_SECRET`
- `VITE_AUTHENTIK_AUTHORIZE_URL` / `MQTT_PUBLIC_ENDPOINT`
- 在已有 Authentik 中参考 [docs/authentik-setup.md](docs/authentik-setup.md)（及 [deploy/authentik/blueprints/locker.yaml](deploy/authentik/blueprints/locker.yaml)）创建 OAuth2 Provider 与 Application，并运行以下命令自动幂等配置用户同步 Webhook（可选同步更新 Back-Channel Logout 地址）：

```bash
python3 scripts/setup-authentik-webhook.py \
  --webhook-url http://<authentik-reachable-backend>/api/auth/authentik-webhook \
  --backchannel-logout-url http://<authentik-reachable-backend>/api/auth/backchannel-logout
```

> 注意：若宿主机设置了 `http_proxy`/`https_proxy`，请确保 Authentik 与后端容器的 `no_proxy` 包含 `host.containers.internal` 及内部服务名（`compose.yaml` 与 `compose.authentik.yaml` 已默认附加，独立部署 Authentik 时也需同步配置）。

3. 拉起核心服务（`redis` + `broker` + `backend`，不启动内置 Authentik）：

```bash
docker compose up -d --build
# Podman 环境可使用：
# uvx podman-compose up -d --build
```

## 本地一体化启动（含可选内置 Authentik）

如果当前环境没有外部 Authentik，需先准备 `.deploy/authentik/{pg,media,templates}` 目录并在 `.env` 中把 `AUTHENTIK_ISSUER`、`VITE_AUTHENTIK_AUTHORIZE_URL` 等指向 `http://localhost:9000/...`（同时设置 `AUTHENTIK_DISCOVERY_URL=http://authentik-server:9000/application/o/locker/.well-known/openid-configuration`），并叠加 `compose.authentik.yaml` 启动：

```bash
mkdir -p .deploy/authentik/pg .deploy/authentik/media .deploy/authentik/templates
docker compose -f compose.yaml -f compose.authentik.yaml up -d --build
# Podman 环境：
# podman-compose -f compose.yaml -f compose.authentik.yaml up -d --build
```

本机默认入口：
- **Maker 门禁控制台 / 后端 API**：`http://127.0.0.1:8080/`（健康检查：`http://127.0.0.1:8080/healthz`）
- **EMQX 控制台**：`http://127.0.0.1:18083`（MQTTS 端口 `8883`）
- **内置 Authentik 控制台（仅叠加 `compose.authentik.yaml` 时）**：`http://localhost:9000`（默认管理员 `akadmin`，初始密码见 `.env` 中 `AUTHENTIK_BOOTSTRAP_PASSWORD`）

## 运行测试（容器化 Rust 工具链）

```bash
podman run --rm -v "$(pwd):/app:Z" -w /app docker.io/library/rust:1-slim-trixie cargo test
```
