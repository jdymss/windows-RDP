# NovaRDP 远程桌面管理台
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-green.svg)


**NovaRDP** 是一款轻量、零第三方依赖的 Windows 远程桌面（RDP）一站式管理工具（简体中文 Tkinter 图形界面），集成了状态检测、必要远程服务启动、组策略覆盖识别、端口修改、兼容加密、强制关防火墙、网域用户授权、RDP 协议握手自检、本机画面测试以及 **`stascorp/rdpwrap`** 多用户并发支持。

## 界面预览

![NovaRDP 界面预览](assets/novardp-preview.png)

## 功能特性

- **全面状态检测**：
  - 当前进程管理员权限状态（支持一键 UAC 提权重启）
  - 远程桌面开关状态及域组策略覆盖检测（`fDenyTSConnections` 与 `Policies\fDenyTSConnections`）
  - 全部 5 项必要远程服务状态检测（`CryptSvc`、`KeyIso`、`TermService`、`SessionEnv`、`UmRdpService`）
  - 当前 RDP 端口号及本机监听状态（Socket 探测 + `netstat` TCP `LISTENING` 双重校验）
  - NLA（网络级身份验证）、加密级别（`MinEncryptionLevel`）与安全层（`SecurityLayer`）状态
  - 精确检测 Windows 防火墙（`mpssvc` + 域/专用/公用配置文件）开关与端口入站放行状态
  - 所属域 / 工作组识别与 `Remote Desktop Users` 组成员列表
  - 本机内网/出口 IPv4 地址自动识别与一键复制（`IP:端口`）
- **一键控制与兼容连接**：
  - **开启远程桌面（强制关防火墙）**：写入注册表允许连接（含组策略同步）、按依赖顺序拉起全部 5 项必要服务，并强制关闭 Windows 全部防火墙
  - **开启远程桌面（放行防火墙）**：不关闭 Windows 防火墙，仅自动放行当前 RDP 端口的入站规则并启用服务
  - **启动必要远程服务**：独立一键解除禁用并按依赖顺序启动 `CryptSvc`、`KeyIso`、`TermService`、`SessionEnv`、`UmRdpService`
  - **强制关闭防火墙**：一键关闭域、专用、公用全部配置文件防火墙
  - **强制刷新策略**：一键执行 `gpupdate /force` 强制刷新本地与域组策略并重新检测状态
  - **允许任何加密方式连接（兼容模式）**：一键设置 `UserAuthentication=0`、`SecurityLayer=0`、`MinEncryptionLevel=0`，兼容旧版及各类第三方 RDP 客户端（支持一键恢复安全推荐模式）
  - 关闭远程桌面、切换 NLA、重启 RDP 服务
- **RDP Wrapper 多用户并发与家庭版支持（融合 `stascorp/rdpwrap`）**：
  - 实时检测 `ServiceDll` 接管状态、`termsrv.dll` 精确版本号与 `rdpwrap.ini` 适配情况
  - 一键下载安装官方 `RDPWrap-v1.6.2`（支持识别同目录离线包 `RDPWrap-v1.6.2.zip`）并自动拉取社区最新 `rdpwrap.ini`（内网离线自动回退程序内置最新版）
  - **自动适配 TermService 版本**：若系统更新后 `rdpwrap.ini` 暂未收录当前 `termsrv.dll` 版本，可自动基于同分支最接近版本生成适配配置并重启生效
  - 一键切换多用户 / 同账号并发远程会话（`fSingleSessionPerUser = 0`）
  - 一键卸载并还原系统原生 `termsrv.dll`，支持联动 `RDPCheck.exe` 进行本地测试
- **远程桌面用户组管理**：
  - 支持将网域用户或组（如 `CORP\zhangsan`、`zhangsan@corp.com`、`CORP\Domain Users`）及本机用户加入 `Remote Desktop Users`（通过 SID `S-1-5-32-555` 兼容中英文系统）
  - 支持查看当前组成员并移除选中成员
- **安全修改端口**：
  - 端口范围校验（`1024–65535`）与常见保留端口提醒
  - 修改前自动检测目标端口是否被本机其他程序占用
  - 自动添加对应的 Windows 防火墙 TCP/UDP 入站放行规则
  - 可选立即重启服务使新端口生效，或一键恢复默认 `3389` 端口
- **开启自检与本机连接画面测试**：
  - **RDP 握手自检**：逐项核查注册表开关、服务状态、防火墙状态，并向本机当前 RDP 端口发送真实 **X.224 Connection Request** 握手包验证服务响应与协商加密模式
  - **本机连接画面测试**：一键拉起系统 `mstsc.exe` 连接本机（默认提供 `127.0.0.2:<端口>` 以绕过同机 `127.0.0.1` 回环限制，也可选本机局域网 IP），直观验证远程桌面登录/连接画面
- **简洁自适应界面**：
  - 自适应小屏幕分辨率与高 DPI 缩放，支持鼠标滚轮滚动
  - 检测与操作日志默认隐藏，点击顶部 **“查看日志”** 按需展开（自动兼容 `UTF-8 / GBK / CP936` 中文命令输出无乱码）；内置自定义程序图标与 **“关于”** 窗口

## 文件说明

- `app.py`：Tkinter 图形界面入口
- `rdp_manager.py`：核心检测、注册表读写、必要服务、防火墙与握手测试模块（仅依赖 Python 标准库）
- `rdpwrap_manager.py`：RDP Wrapper（`stascorp/rdpwrap`）集成管理模块
- `version.py`：软件版本与开源元数据
- `assets/app.ico`：多尺寸程序与窗口图标
- `assets/rdpwrap.ini`：内置最新社区版 RDP Wrapper 适配配置（用于内网离线更新）
- `assets/novardp-preview.png`：软件界面预览图
- `.github/dependabot.yml`：GitHub Actions 依赖自动安全更新配置
- `test_rdp_manager.py`：核心逻辑单元测试
- `启动工具.bat`：Windows 下双击直接运行工具
- `build_exe.bat`：Windows 下使用 PyInstaller 一键编译为单文件 `NovaRDP.exe`（带 `--uac-admin` 管理员权限清单）

## 运行与编译为 EXE

### 方式一：直接下载预编译版本（推荐）

前往 [GitHub Releases](https://github.com/jdymss/windows-RDP/releases) 下载最新发布的 **`NovaRDP.exe`**，以管理员身份双击即可运行（无需安装 Python）。

### 方式二：源码直接运行（需 Python 3.10+）

在 Windows 上双击 `启动工具.bat`，或在命令行运行：

```cmd
python app.py
```

### 方式三：通过 GitHub Actions 云端自动编译

本项目已内置工作流 [.github/workflows/build-windows-exe.yml](.github/workflows/build-windows-exe.yml)：

1. 推送代码到 `main` / `master` 分支，或在 GitHub 仓库 **Actions** 页面手动点击 **Run workflow**。
2. 工作流会自动运行单元测试，读取当前最高 `vX.Y.Z` 标签并将修订号 `+1`（如 `v1.0.5` → `v1.0.6`），注入 `version.py` 后编译 `NovaRDP.exe`。
3. 构建完成后自动发布到 [GitHub Releases](https://github.com/jdymss/windows-RDP/releases) 并上传构建产物。

### 方式四：本地 Windows 编译为独立单文件 `.exe`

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
> 开源协议：本项目基于 [MIT License](LICENSE) 开源 | 预编译程序下载：[GitHub Releases](https://github.com/jdymss/windows-RDP/releases)
