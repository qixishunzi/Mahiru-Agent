<p align="center">
  <img src="https://raw.githubusercontent.com/qixishunzi/Mahiru/main/internal/branding/default.png" width="112" alt="Mahiru">
</p>

<h1 align="center">Mahiru Agent</h1>

<p align="center"><a href="https://github.com/qixishunzi/Mahiru">Mahiru</a> 的服务器端，每台服务器装一个</p>

## 能做什么

- 内嵌 Xray，服务器上不用另装 xray，加减用户不重启
- 流量计量，限速、连接数、设备数（跨服务器合计，由面板协调），封禁和用完流量立即断开
- 端口转发、负载均衡、链式中转
- 只执行面板下发的结构化任务，没有远程命令

## 安装

在面板 **服务器 → 添加服务器** 里复制安装命令，到服务器上用 root 运行。

支持 Debian / Ubuntu / RHEL 系（systemd）和 Alpine（OpenRC），也能装在 LXC、OpenVZ 等容器里；容器里没有权限或内核模块的功能（nftables、WireGuard、tc）会在面板上显示为不可用。

装好后输入 `mahiru-node` 打开菜单：

```bash
mahiru-node status      # 状态
mahiru-node update      # 更新
mahiru-node log         # 日志
mahiru-node restart     # 重启
mahiru-node uninstall   # 卸载
```

## 构建

```bash
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/mahiru-agent-linux-amd64 ./cmd/mahiru-agent
```

Xray 分支的模块路径和仓库不同，构建时需要：

```bash
export GONOPROXY=github.com/qixishunzi GONOSUMDB=github.com/qixishunzi
```

推送 `vX.Y.Z` 标签会自动发布，面板更新时从这里取最新版。

## 许可

内嵌 Xray-core（MPL-2.0）的 [Mahiru 分支](https://github.com/qixishunzi/Xray-core/tree/mahiru)，改动都在这个公开分支里。
