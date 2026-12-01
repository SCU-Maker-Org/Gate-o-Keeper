# Podman Quadlet 部署

这套配置使用 rootless Podman 和 systemd 用户服务管理 Redis、EMQX 和后端，认证由外部 Authentik 提供。宿主机需使用 cgroup v2。单元在 Podman 6.2.1 上验证。

## 安装与启动

从长期存放代码的仓库根目录执行。先按[共用配置](../../README.md#共用配置)准备 `.env`、MQTTS 证书和外部 Authentik，再安装两个链接。

```bash
mkdir -p .deploy/data .deploy/redis .deploy/emqx
config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$config_home/containers/systemd" "$config_home/locker"
ln -sT "$PWD/deploy/quadlet" "$config_home/containers/systemd/locker"
ln -sT "$PWD/.env" "$config_home/locker/locker.env"
systemctl --user daemon-reload
systemctl --user start locker-backend.service
```

后端单元会触发镜像构建，并等待 Redis 和 EMQX 健康。`HTTP_ADDR` 和 `MQTTS_ADDR` 从 `.env` 读取，省略时使用 `0.0.0.0:8080` 和 `0.0.0.0:8883`。自定义地址请填写完整的 `IP:端口`，默认值可以通过省略对应配置项使用。EMQX 管理端口绑定在 `127.0.0.1:18083`。

如果需要在宿主机启动时自动运行，并在退出登录后继续运行，可为部署账号开启 `loginctl enable-linger`。服务已通过单元中的 `[Install]` 加入用户的 `default.target`。

## 查看状态、更新与停止

```bash
systemctl --user status locker-backend.service locker-broker.service locker-redis.service
journalctl --user -u locker-backend.service -u locker-broker.service -u locker-redis.service -f
curl -fsS http://127.0.0.1:8080/healthz
```

修改运行时配置后，重启受影响的服务。重启 EMQX 后再次启动 `locker-backend.service`，确保后端随依赖恢复。更新代码或修改前端 OIDC 构建参数后，先重建镜像再启动后端。单元文件有改动时先执行 `daemon-reload`。

```bash
systemctl --user restart locker-backend-image-build.service
systemctl --user restart locker-backend.service
```

停止整套服务时执行：

```bash
systemctl --user stop locker-backend.service locker-broker.service locker-redis.service
```

## 从 Compose 切换

沿用同一个 rootless Podman 用户和仓库目录。备份 SQLite 和 EMQX 数据后，先停止原 Compose 项目，再启动 Quadlet。

EMQX 按节点名选取 Mnesia 数据目录。`.env` 已设置固定 `EMQX_NODE_NAME` 的实例可沿用该值。旧节点名随容器 IP 生成的实例可在停止前用 `emqx ctl data export` 导出，启动 Quadlet 后用 `emqx ctl data import <文件名>` 恢复。Quadlet 默认节点名为 `emqx@127.0.0.1`。[EMQX 备份与恢复](https://docs.emqx.com/zh/emqx/latest/guides/backup-restore.html)

切换后确认 `/healthz`、Authentik 登录，以及门锁适配器的 MQTTS 连接和状态上报。
