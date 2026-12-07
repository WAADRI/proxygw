# Windows 原生服务（无需 NSSM）

`proxygw-server.exe` / `proxygw-client.exe` 现在同时是普通控制台程序和原生 Windows 服务程序。
二进制内置了 `install` / `uninstall` / `start` / `stop` / `restart` / `status` 命令，直接通过
Windows Service Control Manager（SCM）注册和运行，**不再需要 NSSM、WinSW 或 `sc create`**。

> 安装、卸载、启动、停止、重启都需要**管理员权限**。请使用“以管理员身份运行”的 PowerShell。

## 1. 部署文件

```powershell
New-Item -ItemType Directory -Force C:\proxygw
Copy-Item .\proxygw-client.exe C:\proxygw\
Copy-Item .\config.client.yaml C:\proxygw\
```

服务端把文件名换成 `proxygw-server.exe` / `config.server.yaml`，命令相同。

## 2. 安装并启动

```powershell
cd C:\proxygw

# 客户端节点（默认服务名 proxygw-client，自动启动）
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml

# 服务端
.\proxygw-server.exe install -config C:\proxygw\config.server.yaml
```

`install` 默认会：

- 创建自动启动的 Windows 服务；
- 把绝对路径的 `-config` 写入服务启动参数；
- 在同目录创建日志文件 `proxygw-client.log` / `proxygw-server.log`；
- 安装后立即启动服务；
- 设置失败恢复：服务异常退出后由 SCM 按 5s / 15s / 60s 重启。

服务进程的工作目录会自动切换到配置文件所在目录，因此配置中的相对路径（如
`state_dir: ./state`）会按配置文件目录解析，而不是 `C:\Windows\System32`。

### 常用安装选项

```powershell
# 只安装，不立即启动
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml -no-start

# 手动启动
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml -start manual

# 自定义日志文件
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml `
  -log-file D:\logs\proxygw-client.log

# 自定义服务名
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml `
  -service-name proxygw-node-hk

# 非 LocalSystem 账号（需要事先授予“作为服务登录”权限）
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml `
  -account "DOMAIN\svc-proxygw" -password "***"
```

`-start` 可取 `auto`（默认）、`manual`、`disabled`；`-delayed` 使用延迟自动启动。

## 3. 日常管理

```powershell
.\proxygw-client.exe status
.\proxygw-client.exe start
.\proxygw-client.exe stop
.\proxygw-client.exe restart
```

自定义服务名时每条命令都带同样的 `-service-name`：

```powershell
.\proxygw-client.exe status  -service-name proxygw-node-hk
.\proxygw-client.exe restart -service-name proxygw-node-hk
```

服务名默认：

- 客户端：`proxygw-client`
- 服务端：`proxygw-server`

## 4. 日志

服务模式没有控制台，日志写入安装时指定的文件：

```text
C:\proxygw\proxygw-client.log
C:\proxygw\proxygw-server.log
```

日志是追加写入，当前版本不做自动轮转；生产环境可用 Windows 日志收集工具或定期归档。
首次启动打印的随机密码/令牌也会写入该日志，请限制文件 ACL。

## 5. 卸载

```powershell
.\proxygw-client.exe stop
.\proxygw-client.exe uninstall
```

`uninstall` 会停止并删除服务，但**不会删除**配置、状态目录和日志文件；确认不再需要后手动清理：

```powershell
Remove-Item -Recurse -Force C:\proxygw\state
Remove-Item C:\proxygw\config.client.yaml
Remove-Item C:\proxygw\proxygw-client.log
```

## 6. 从 NSSM 迁移

先移除旧服务，再安装原生服务：

```powershell
nssm stop proxygw-client
nssm remove proxygw-client confirm

cd C:\proxygw
.\proxygw-client.exe install -config C:\proxygw\config.client.yaml
```

配置、`state` 目录和节点 ID 不变。

## 7. 在线更新

原生服务的 `ImagePath` 中包含当前二进制绝对路径和 `-service-name`，面板在线更新会
自动识别服务：

1. 停止服务；
2. 等待旧进程退出；
3. 替换二进制；
4. 启动服务。

如果自动识别失败，可在服务环境变量中设置 `UPDATE_SERVICE_NAME=<服务名>`。
更新 helper 通过一次性计划任务以 SYSTEM 身份运行，完成后面板会显示版本状态。

## 8. 防火墙

- 服务端：放行 TCP 443（面板+wss）与 **UDP 443**（QUIC），以及代理入口端口 8080/1080。
- 客户端：**不需要**放行任何入站端口。

```powershell
New-NetFirewallRule -DisplayName "proxygw server tcp" -Direction Inbound -Protocol TCP -LocalPort 443,8080,1080 -Action Allow
New-NetFirewallRule -DisplayName "proxygw server udp" -Direction Inbound -Protocol UDP -LocalPort 443 -Action Allow
```
