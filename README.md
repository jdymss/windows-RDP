# Windows 远程桌面（RDP）检测与端口修改工具

> 开源协议：本项目基于 [MIT License](LICENSE) 开源 | 预编译 EXE 下载：[GitHub Releases](https://github.com/jdymss/windows-RDP/releases)

本工具提供直观的简体中文图形界面（Tkinter），用于在 Windows 系统上快速检测远程桌面状态、开启/关闭远程桌面服务、配置 NLA 网络级身份验证、安全修改 RDP 监听端口并自动配置 Windows 防火墙放行规则。

## 功能特性

- **全面状态检测**：
  - 当前进程管理员权限状态（支持一键 UAC 提权重启）
  - 远程桌面开关状态（`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections`）
  - `TermService` 服务运行状态与启动类型
  - 当前 RDP 端口号及本机监听状态
  - NLA（网络级身份验证）、加密级别（`MinEncryptionLevel`）与安全层（`SecurityLayer`）状态
  - 所属域 / 工作组识别与 `Remote Desktop Users` 组成员列表
  - Windows 防火墙当前端口入站放行状态
  - 本机内网/出口 IPv4 地址自动识别与一键复制（`IP:端口`）
- **一键控制与兼容连接**：
  - 开启远程桌面（自动写入注册表、启用 `TermService` / `SessionEnv` / `UmRdpService` 并**默认强制关闭 Windows 全部防火墙**）
  - 一键强制关闭系统防火墙（域/专用/公用）
  - 关闭远程桌面
  - 开启/关闭 NLA 身份验证
  - **允许任何加密方式连接（兼容模式）**：一键设置 `UserAuthentication=0`、`SecurityLayer=0`、`MinEncryptionLevel=0`，兼容旧版及各类第三方 RDP 客户端（同时支持一键恢复安全推荐模式）
  - 重启 `TermService` 服务
- **RDP Wrapper 多用户并发与家庭版支持（融合 `stascorp/rdpwrap`）**：
  - 实时检测 `ServiceDll` 接管状态、`termsrv.dll` 版本号与 `rdpwrap.ini` 适配情况
  - 一键下载安装官方 `RDPWrap-v1.6.2` 并自动拉取社区最新 `rdpwrap.ini`
  - 一键切换多用户/同账号并发远程会话（`fSingleSessionPerUser = 0`）
  - 一键卸载并还原系统原生 `termsrv.dll`，支持联动 `RDPCheck.exe` 测试
- **远程桌面用户组管理**：
  - 支持将网域用户或组（如 `CORP\zhangsan`、`zhangsan@corp.com`、`CORP\Domain Users`）及本机用户加入 `Remote Desktop Users`（通过 SID `S-1-5-32-555` 兼容中英文系统）
  - 支持查看当前组成员并移除选中成员
- **安全修改端口**：
  - 端口范围校验（`1024–65535`）与常见保留端口提醒
  - 修改前自动检测目标端口是否被本机其他程序占用
  - 自动添加对应的 Windows 防火墙 TCP/UDP 入站放行规则
  - 可选立即重启 `TermService` 服务使新端口生效，或一键恢复默认 `3389` 端口
- **开启自检与本机连接画面测试**：
  - **RDP 握手自检**：逐项核查注册表开关、`TermService` 服务状态、防火墙放行规则，并向本机当前 RDP 端口发送真实 **X.224 Connection Request** 握手包验证服务响应与协商加密模式
  - **本机连接画面测试**：一键拉起系统 `mstsc.exe` 连接本机（默认提供 `127.0.0.2:<端口>` 以绕过同机 `127.0.0.1` 回环限制，也可选本机局域网 IP），直观验证远程桌面登录/连接画面

## 文件说明

- `app.py`：Tkinter 图形界面入口
- `rdp_manager.py`：核心检测、注册表读写、服务与防火墙管理模块（仅依赖 Python 标准库）
- `rdpwrap_manager.py`：RDP Wrapper（`stascorp/rdpwrap`）集成管理模块
- `version.py`：软件版本与开源元数据
- `test_rdp_manager.py`：核心逻辑单元测试
- `启动工具.bat`：Windows 下双击直接运行工具
- `build_exe.bat`：Windows 下使用 PyInstaller 一键编译为单文件 `.exe`（带 `--uac-admin` 管理员权限清单）

## 运行与编译为 EXE

### 方式一：源码直接运行（需 Python 3.10+）

在 Windows 上双击 `启动工具.bat`，或在命令行运行：

```cmd
python app.py
```

### 方式二：通过 GitHub Actions 云端自动编译为 `.exe`（推荐）

本项目已内置工作流 [.github/workflows/build-windows-exe.yml](.github/workflows/build-windows-exe.yml)，无需本地安装 Windows 环境即可自动编译：

1. 将 `/root/Antigravity/Projects/windows-rdp-tool/` 推送到 GitHub 仓库的 `main` 或 `master` 分支（也可推送 `v*` 标签如 `v1.0.0`）。
2. 打开 GitHub 仓库页面的 **Actions** 标签页，选择 **编译 Windows 远程桌面工具 EXE**（支持随时点击 **Run workflow** 手动触发）。
3. 等待构建完成后，工作流会自动根据仓库现有最高 `vX.Y.Z` 标签递增修订号（如 `v1.0.0` -> `v1.0.1`），将新版本号写入程序“关于”信息中，并自动在 [GitHub Releases](https://github.com/jdymss/windows-RDP/releases) 发布对应新版本的 `NovaRDP.exe`（也可在 Actions 页面 **Artifacts** 下载）。

### 方式三：本地 Windows 编译为独立单文件 `.exe`

在 Windows 电脑上双击运行 `build_exe.bat`（会自动检测并安装 PyInstaller），编译完成后生成：

```text
dist\NovaRDP.exe
```

该 `.exe` 自带管理员权限请求清单（`--uac-admin`），可直接拷贝到任意未安装 Python 的 Windows 10 / 11 / Server 机器上双击运行。

## 注意事项

1. 修改注册表、Windows 防火墙规则及重启 `TermService` 服务需要**管理员权限**。
2. 若您当前正在通过远程桌面连接目标机器，修改端口并立即重启 `TermService` 服务会导致当前远程会话短暂断开，需使用新端口重新连接。
3. 若服务器位于阿里云、腾讯云、AWS 等云平台或路由器后方，修改端口后请同步在**云安全组 / 路由器端口转发**中放行新端口。

## 开源协议

本项目采用 **[MIT License](LICENSE)** 开源协议，允许自由使用、修改与分发，详情请参阅仓库根目录下的 [LICENSE](LICENSE) 文件。
