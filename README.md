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
- [deploy/compose/](deploy/compose/)：Compose 编排，支持核心服务和可选内置 Authentik
- [deploy/quadlet/](deploy/quadlet/README.md)：Podman Quadlet 部署，由 systemd 管理核心服务，接入外部 Authentik
- `Containerfile`：两种部署方式共用的后端与前端镜像构建文件

## 部署

- [Podman Quadlet](deploy/quadlet/README.md) 使用 systemd 管理服务，接入外部 Authentik。
- [Compose](deploy/compose/README.md) 支持外部 Authentik，也可以在本地一并启动内置 Authentik。

### 共用配置

1. 生成 MQTTS 证书（私有 CA + 服务端 + 客户端 mTLS 证书）并初始化 `.deploy/` 数据目录：

```bash
mkdir -p .deploy/data .deploy/redis .deploy/emqx
./scripts/gen-certs.sh ./.deploy/cert
```

2. 准备 `.env` 环境变量（仓库提供两套模板：日常部署直接复制精简版 `.env.example`，未配置项自动走默认值；如需调整端口、证书路径或内部密钥等高级参数，可参考完整版 [.env.full.example](.env.full.example)）：

```bash
cp .env.example .env
```

重点确认以下项（修改 `VITE_*` 或 `AUTHENTIK_CLIENT_ID` 后需重建后端镜像）：
- `JWT_SECRET`
- `AUTHENTIK_ISSUER` / `AUTHENTIK_CLIENT_ID` / `AUTHENTIK_CLIENT_SECRET` / `AUTHENTIK_API_TOKEN` / `AUTHENTIK_WEBHOOK_SECRET`
- `VITE_AUTHENTIK_AUTHORIZE_URL` / `MQTT_PUBLIC_ENDPOINT`

接入外部 Authentik 时，按 [Authentik 配置指南](docs/authentik-setup.md) 创建 OAuth2 Provider 与 Application，再运行以下命令配置用户同步 Webhook。也可同时更新 Back-Channel Logout 地址。

```bash
python3 scripts/setup-authentik-webhook.py \
  --webhook-url http://<authentik-reachable-backend>/api/auth/authentik-webhook \
  --backchannel-logout-url http://<authentik-reachable-backend>/api/auth/backchannel-logout
```

> 若宿主机设置了 `http_proxy`/`https_proxy`，请确保独立部署的 Authentik 容器在 `no_proxy` 中包含 `host.containers.internal` 及其访问后端所用的服务名。仓库里的后端和内置 Authentik 已附加所需的内部服务名。

### 默认访问地址

- **Maker 门禁控制台 / 后端 API**：`http://127.0.0.1:8080/`（健康检查：`http://127.0.0.1:8080/healthz`）
- **EMQX 控制台**：`http://127.0.0.1:18083`（MQTTS 端口 `8883`）

## 运行测试（容器化 Rust 工具链）

```bash
podman run --rm -v "$(pwd):/app:Z" -w /app docker.io/library/rust:1-slim-trixie cargo test
```
