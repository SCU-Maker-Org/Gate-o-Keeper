# Compose 部署

先按[共用配置](../../README.md#共用配置)在仓库根目录准备 `.env` 和 MQTTS 证书。日常操作从仓库根目录运行。

```bash
./deploy/compose/launch.sh  # 接入外部 Authentik
./deploy/compose/stop.sh    # 停止核心服务
./deploy/compose/update.sh  # 更新 Compose 部署的后端
```

脚本使用 `.env` 的 `COMPOSE_PROJECT_NAME`，缺省为 `locker`。原先直接运行 Compose 的实例应沿用实际项目名，可给脚本传 `-p <项目名>`。如需直接调用 Compose，从仓库根目录显式传入项目名和环境文件。

```bash
uvx podman-compose --env-file "$PWD/.env" -p locker -f "$PWD/deploy/compose/compose.yaml" up -d --build
```

Docker Compose 使用相同参数。

## 本地一体化部署

在 `.env` 中设置以下登录地址。初始管理员密码通过 `AUTHENTIK_BOOTSTRAP_PASSWORD` 配置。

```dotenv
AUTHENTIK_ISSUER=http://localhost:9000/application/o/locker/
VITE_AUTHENTIK_AUTHORIZE_URL=http://localhost:9000/application/o/authorize/
AUTHENTIK_DISCOVERY_URL=http://authentik-server:9000/application/o/locker/.well-known/openid-configuration
```

```bash
./deploy/compose/launch.sh --with-authentik
./deploy/compose/stop.sh --with-authentik
```

内置 Authentik 控制台位于 `http://localhost:9000`，默认管理员为 `akadmin`。直接调用 Compose 时，在 `up` 前叠加 `-f "$PWD/deploy/compose/compose.authentik.yaml"`。

## 从根目录仍有 Compose YAML 的版本升级

首次升级到这个目录布局时，先用 `git pull --ff-only` 更新工作树，再运行 `./deploy/compose/update.sh --force`。旧版更新脚本在拉取代码后会继续查找根目录的 Compose 文件。已有容器沿用原项目名，数据继续使用根目录 `.deploy/`。
