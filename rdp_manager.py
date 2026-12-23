"""
Windows 远程桌面（RDP）检测、开关控制与端口修改核心模块。

仅依赖 Python 标准库（winreg / subprocess / ctypes / socket），
在非 Windows 环境下可安全导入并配合 Mock 进行单元测试。
"""

from __future__ import annotations

import ctypes
import locale
import os
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable, Optional

try:
    import winreg
except ImportError:  # 非 Windows 环境（例如 Linux 下运行单元测试）
    winreg = None  # type: ignore[assignment]


TS_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
TS_POLICY_REG_PATH = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
RDP_TCP_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
RDP_DEP_SERVICES = ("CryptSvc", "KeyIso")
RDP_RELATED_SERVICES = ("TermService", "SessionEnv", "UmRdpService")
RDP_ALL_REQUIRED_SERVICES = RDP_DEP_SERVICES + RDP_RELATED_SERVICES
DEFAULT_RDP_PORT = 3389
CUSTOM_FW_RULE_PREFIX = "Antigravity-RDP-Port-"

# 常见高危或系统保留端口，修改时给出明确提示
COMMON_RESERVED_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 135, 137, 138, 139,
    143, 443, 445, 993, 995, 1433, 1521, 3306, 5432, 6379, 8080,
}


@dataclass
class RdpStatus:
    """远程桌面当前状态快照。"""

    is_windows: bool
    is_admin: bool
    rdp_enabled: Optional[bool]
    nla_enabled: Optional[bool]
    security_layer: Optional[int]
    min_encryption_level: Optional[int]
    single_session_per_user: Optional[bool]
    port: Optional[int]
    port_listening: bool
    service_state: str  # RUNNING / STOPPED / UNKNOWN / ERROR
    service_start_type: str  # AUTO / DEMAND / DISABLED / UNKNOWN
    related_services: dict[str, str]
    policy_rdp_denied: Optional[bool]
    firewall_enabled: Optional[bool]
    firewall_allowed: Optional[bool]
    is_domain_joined: bool
    domain_name: str
    rdp_group_members: list[str]
    local_ips: list[str]
    error_message: str = ""


@dataclass
class ActionResult:
    """操作执行结果。"""

    success: bool
    message: str
    details: str = ""


def is_windows() -> bool:
    """判断当前是否为 Windows 系统。"""
    return os.name == "nt"


def is_admin() -> bool:
    """检测当前进程是否具有管理员权限。"""
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(script_path: Optional[str] = None) -> ActionResult:
    """
    通过 Windows UAC 请求管理员权限重启当前程序。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法执行 UAC 提权。")

    target = script_path or os.path.abspath(sys.argv[0])
    # 打包为 EXE 时 sys.executable 即为自身；源码运行时使用 pythonw/python 启动脚本
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = " ".join(f'"{arg}"' for arg in sys.argv[1:])
    else:
        exe = sys.executable
        # 优先使用 pythonw.exe 避免弹出额外控制台窗口
        pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(pythonw):
            exe = pythonw
        params = f'"{target}"'
        if len(sys.argv) > 1:
            params += " " + " ".join(f'"{arg}"' for arg in sys.argv[1:])

    try:
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        if ret <= 32:
            return ActionResult(False, f"UAC 提权请求被拒绝或失败（错误码：{ret}）。")
        return ActionResult(True, "已发起管理员权限重启请求。")
    except Exception as exc:
        return ActionResult(False, f"UAC 提权异常：{exc}")


def validate_port(port_text: str) -> tuple[bool, Optional[int], str]:
    """
    校验用户输入端口号是否合法。

    允许范围：1024-65535（以及标准默认端口 3389）。
    """
    raw = str(port_text).strip()
    if not raw.isdigit():
        return False, None, "端口号必须为纯数字。"

    port = int(raw)
    if port < 1024 or port > 65535:
        return False, None, "为避免与系统特权端口冲突，请输入 1024 至 65535 之间的端口号。"

    warning = ""
    if port in COMMON_RESERVED_PORTS:
        warning = f"提示：端口 {port} 常用于其他常见服务，请确认未被业务占用。"
    return True, port, warning


def _get_windows_codepages() -> list[str]:
    """通过 Win32 API 获取当前 Windows 系统的真实 OEM 与 ANSI 代码页（兼容简/繁/日/韩/英等所有版本）。"""
    if not is_windows():
        return []
    pages: list[str] = []
    try:
        kernel32 = ctypes.windll.kernel32
        for fn_name in ("GetOEMCP", "GetACP"):
            fn = getattr(kernel32, fn_name, None)
            if fn is not None:
                cp = int(fn())
                if cp > 0:
                    name = f"cp{cp}"
                    if name not in pages:
                        pages.append(name)
    except Exception:
        pass
    return pages


def _decode_cmd_bytes(raw: bytes) -> str:
    """
    智能解码系统命令输出，兼容简体中文、繁体中文、日文、韩文、英文等所有 Windows 版本：
    1. 识别 UTF-8 / UTF-16 BOM；
    2. 尝试严格 UTF-8；
    3. 优先使用系统真实 GetOEMCP / GetACP 代码页（避免 CJK 编码重叠误解）；
    4. 回退常见多语言代码页。
    """
    if not raw:
        return ""

    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass

    cjk_system_pages = [
        cp for cp in _get_windows_codepages()
        if cp.lower() in ("cp936", "cp950", "cp932", "cp949", "cp54936", "gbk", "gb18030", "big5")
    ]
    other_system_pages = [
        cp for cp in _get_windows_codepages()
        if cp not in cjk_system_pages
    ]

    candidates: list[str] = ["utf-8"]
    candidates.extend(cjk_system_pages)
    candidates.extend(["gb18030", "big5", "cp932", "cp949"])
    candidates.extend(other_system_pages)
    pref = locale.getpreferredencoding(False)
    if pref:
        candidates.append(pref)
    candidates.append("cp1252")

    seen: set[str] = set()
    for enc in candidates:
        norm = enc.lower()
        if norm in seen:
            continue
        seen.add(norm)
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue

    return raw.decode("utf-8", errors="replace")


def _run_cmd(
    args: list[str],
    timeout: int = 15,
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    """执行系统命令，隐藏 Windows 控制台黑框并自动兼容 UTF-8/GBK 输出。"""
    creationflags = 0
    if is_windows():
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    raw_input = input_text.encode("utf-8") if input_text is not None else None
    proc = subprocess.run(
        args,
        input=raw_input,
        capture_output=True,
        timeout=timeout,
        creationflags=creationflags,
    )
    return subprocess.CompletedProcess(
        args=proc.args,
        returncode=proc.returncode,
        stdout=_decode_cmd_bytes(proc.stdout or b""),
        stderr=_decode_cmd_bytes(proc.stderr or b""),
    )


def _read_reg_dword(subkey: str, value_name: str) -> Optional[int]:
    """读取 HKLM 注册表中的 DWORD 值。"""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
    except OSError:
        return None


def _write_reg_dword(subkey: str, value_name: str, value: int) -> None:
    """写入 HKLM 注册表中的 DWORD 值（需要管理员权限）。"""
    if winreg is None:
        raise RuntimeError("当前平台不支持 Windows 注册表操作。")
    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        subkey,
        0,
        winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
    ) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, int(value))


def get_local_ipv4_addresses() -> list[str]:
    """获取本机可用的局域网/公网 IPv4 地址（排除 127.0.0.1）。"""
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass

    # 补充通过 UDP 路由探测首选出口 IP
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            primary_ip = sock.getsockname()[0]
            if primary_ip and not primary_ip.startswith("127."):
                if primary_ip in ips:
                    ips.remove(primary_ip)
                ips.insert(0, primary_ip)
    except OSError:
        pass

    return ips


def is_port_listening(port: int, host: str = "127.0.0.1", timeout: float = 0.4) -> bool:
    """检测本机指定 TCP 端口是否处于监听状态（结合 Socket 探测与 netstat 监听核查）。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                return True
    except OSError:
        pass

    if is_windows():
        try:
            res = _run_cmd(["netstat", "-ano", "-p", "TCP"], timeout=8)
            if res.returncode == 0:
                pattern = re.compile(rf"^\s*TCP\s+\S+:{port}\s+\S+\s+LISTENING\b", re.IGNORECASE | re.MULTILINE)
                if pattern.search(res.stdout):
                    return True
        except Exception:
            pass
    return False


def is_port_excluded_by_windows(port: int) -> bool:
    """检测端口是否被 Windows 动态端口排除范围（excludedportrange）占用。"""
    if not is_windows():
        return False
    try:
        res = _run_cmd(["netsh", "int", "ipv4", "show", "excludedportrange", "protocol=tcp"], timeout=8)
        if res.returncode == 0:
            for m in re.finditer(r"^\s*(\d+)\s+(\d+)\s*$", res.stdout, re.MULTILINE):
                start_p, end_p = int(m.group(1)), int(m.group(2))
                if start_p <= port <= end_p:
                    return True
    except Exception:
        pass
    return False


def is_port_in_use(port: int) -> bool:
    """检测目标端口是否已被其他程序占用（尝试绑定 0.0.0.0）。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            sock.bind(("0.0.0.0", port))
            return False
    except OSError:
        return True


def parse_sc_query_output(output: str) -> str:
    """解析 `sc query TermService` 输出中的服务状态。"""
    match = re.search(r"STATE\s*:\s*\d+\s+([A-Z_]+)", output)
    if match:
        return match.group(1)
    return "UNKNOWN"


def parse_sc_qc_output(output: str) -> str:
    """解析 `sc qc TermService` 输出中的启动类型。"""
    match = re.search(r"START_TYPE\s*:\s*\d+\s+([A-Z_]+)", output)
    if not match:
        return "UNKNOWN"
    raw = match.group(1)
    if "AUTO" in raw:
        return "AUTO"
    if "DEMAND" in raw:
        return "DEMAND"
    if "DISABLED" in raw:
        return "DISABLED"
    return raw


def get_service_status(service_name: str) -> tuple[str, str]:
    """查询指定 Windows 服务的运行状态与启动类型。"""
    if not is_windows():
        return "UNKNOWN", "UNKNOWN"

    state = "UNKNOWN"
    start_type = "UNKNOWN"
    try:
        res = _run_cmd(["sc", "query", service_name])
        if res.returncode == 0:
            state = parse_sc_query_output(res.stdout)
    except Exception:
        state = "ERROR"

    try:
        res_qc = _run_cmd(["sc", "qc", service_name])
        if res_qc.returncode == 0:
            start_type = parse_sc_qc_output(res_qc.stdout)
    except Exception:
        start_type = "UNKNOWN"

    return state, start_type


def get_termservice_status() -> tuple[str, str]:
    """查询 TermService 服务运行状态与启动类型。"""
    return get_service_status("TermService")


def ensure_rdp_services_running(
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bool, list[str]]:
    """
    按依赖顺序确保远程桌面全部必要服务
    （CryptSvc / KeyIso / SessionEnv / UmRdpService / TermService）
    已解除禁用、设为自动启动并处于 RUNNING 状态。
    """
    logs: list[str] = []
    all_running = True

    def _log(msg: str) -> None:
        logs.append(msg)
        if log_cb:
            log_cb(msg)

    for svc in RDP_ALL_REQUIRED_SERVICES:
        _run_cmd(["sc", "config", svc, "start=", "auto"])
        state, _ = get_service_status(svc)
        if state != "RUNNING":
            _log(f"正在启动必要远程服务 {svc}...")
            res_start = _run_cmd(["net", "start", svc], timeout=30)
            new_state, _ = get_service_status(svc)
            if res_start.returncode == 0 or new_state == "RUNNING":
                _log(f"[已启动] {svc} -> RUNNING（自动启动）")
            else:
                all_running = False
                err = res_start.stderr.strip() or res_start.stdout.strip()
                _log(f"[失败] {svc} 未能启动（当前状态：{new_state}）：{err}")
        else:
            _log(f"[正常] {svc} -> RUNNING")

    return all_running, logs


def start_required_rdp_services(
    log_cb: Optional[Callable[[str], None]] = None,
) -> ActionResult:
    """一键解除禁用并启动所有必要的远程桌面相关服务。"""
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法启动远程桌面必要服务。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    all_ok, logs = ensure_rdp_services_running(log_cb=log_cb)
    if all_ok:
        return ActionResult(
            True,
            "全部必要的远程桌面服务已启动并设为自动运行。",
            "\n".join(logs),
        )
    return ActionResult(
        False,
        "部分必要远程服务启动失败，请查看详情排查。",
        "\n".join(logs),
    )


def is_firewall_enabled() -> Optional[bool]:
    """
    精确检测 Windows 防火墙（域/专用/公用）是否处于开启状态。
    """
    if not is_windows():
        return None

    # 1. 若防火墙核心服务 mpssvc 未运行，防火墙必定处于关闭状态
    try:
        svc_res = _run_cmd(["sc", "query", "mpssvc"], timeout=8)
        if svc_res.returncode == 0 and parse_sc_query_output(svc_res.stdout) != "RUNNING":
            return False
    except Exception:
        pass

    # 2. 使用 PowerShell 查询所有防火墙配置文件状态
    try:
        res = _run_cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                (
                    "(Get-NetFirewallProfile -ErrorAction Stop | "
                    "ForEach-Object { \"$($_.Name)=$($_.Enabled)\" }) -join ';'"
                ),
            ],
            timeout=10,
        )
        if res.returncode == 0 and "=" in res.stdout:
            pairs = [p.strip() for p in res.stdout.strip().splitlines()[-1].split(";") if "=" in p]
            if pairs:
                enabled_flags = [p.split("=", 1)[1].strip().lower() in ("true", "1") for p in pairs]
                return any(enabled_flags)
    except Exception:
        pass

    # 3. 回退 netsh：使用正则精确匹配 State/状态 行，避免误命中其他单词中的 ON
    try:
        res = _run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=10)
        if res.returncode == 0:
            states = re.findall(r"(?:State|状态)\s+(ON|OFF|启用|关闭)", res.stdout, re.IGNORECASE)
            if states:
                return any(s.upper() in ("ON", "启用") for s in states)
    except Exception:
        pass
    return None


def check_firewall_port_allowed(port: int) -> Optional[bool]:
    """
    检查 Windows 防火墙是否存在放行指定端口的入站规则。

    对于默认端口 3389，同时检查系统内置远程桌面规则是否启用。
    """
    if not is_windows():
        return None

    try:
        # 检查自定义规则或精确端口匹配规则
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                f"$rules = Get-NetFirewallPortFilter -Protocol TCP | "
                f"Where-Object {{ $_.LocalPort -eq '{port}' }} | "
                f"Get-NetFirewallRule | "
                f"Where-Object {{ $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }}; "
                f"if ($rules) {{ 'ALLOWED' }} else {{ 'BLOCKED' }}"
            ),
        ]
        res = _run_cmd(cmd, timeout=10)
        if res.returncode == 0:
            text = res.stdout.strip().upper()
            if "ALLOWED" in text:
                return True
            if "BLOCKED" in text:
                return False
    except Exception:
        pass
    return None


def detect_rdp_status() -> RdpStatus:
    """执行完整的远程桌面状态检测。"""
    if not is_windows():
        return RdpStatus(
            is_windows=False,
            is_admin=False,
            rdp_enabled=None,
            nla_enabled=None,
            security_layer=None,
            min_encryption_level=None,
            single_session_per_user=None,
            port=None,
            port_listening=False,
            service_state="UNKNOWN",
            service_start_type="UNKNOWN",
            related_services={},
            policy_rdp_denied=None,
            firewall_enabled=None,
            firewall_allowed=None,
            is_domain_joined=False,
            domain_name="WORKGROUP",
            rdp_group_members=[],
            local_ips=get_local_ipv4_addresses(),
            error_message="当前运行在非 Windows 系统，仅可预览界面，无法读取 Windows 注册表与服务。",
        )

    deny_val = _read_reg_dword(TS_REG_PATH, "fDenyTSConnections")
    policy_deny_val = _read_reg_dword(TS_POLICY_REG_PATH, "fDenyTSConnections")
    policy_rdp_denied = None if policy_deny_val is None else (policy_deny_val == 1)
    if policy_deny_val is not None:
        rdp_enabled: Optional[bool] = (policy_deny_val == 0)
    else:
        rdp_enabled = None if deny_val is None else (deny_val == 0)

    nla_val = _read_reg_dword(RDP_TCP_REG_PATH, "UserAuthentication")
    nla_enabled = None if nla_val is None else (nla_val == 1)

    security_layer = _read_reg_dword(RDP_TCP_REG_PATH, "SecurityLayer")
    min_encryption_level = _read_reg_dword(RDP_TCP_REG_PATH, "MinEncryptionLevel")
    single_val = _read_reg_dword(TS_REG_PATH, "fSingleSessionPerUser")
    single_session_per_user = None if single_val is None else (single_val != 0)

    port = _read_reg_dword(RDP_TCP_REG_PATH, "PortNumber")
    port_listening = is_port_listening(port) if port is not None else False
    service_state, service_start_type = get_termservice_status()
    related_services = {svc: get_service_status(svc)[0] for svc in RDP_ALL_REQUIRED_SERVICES}
    firewall_enabled = is_firewall_enabled()
    firewall_allowed = check_firewall_port_allowed(port) if port is not None else None
    is_domain_joined, domain_name = get_domain_info()
    rdp_group_members = get_rdp_group_members()

    return RdpStatus(
        is_windows=True,
        is_admin=is_admin(),
        rdp_enabled=rdp_enabled,
        nla_enabled=nla_enabled,
        security_layer=security_layer,
        min_encryption_level=min_encryption_level,
        single_session_per_user=single_session_per_user,
        port=port,
        port_listening=port_listening,
        service_state=service_state,
        service_start_type=service_start_type,
        related_services=related_services,
        policy_rdp_denied=policy_rdp_denied,
        firewall_enabled=firewall_enabled,
        firewall_allowed=firewall_allowed,
        is_domain_joined=is_domain_joined,
        domain_name=domain_name,
        rdp_group_members=rdp_group_members,
        local_ips=get_local_ipv4_addresses(),
    )


def disable_all_firewalls() -> ActionResult:
    """
    强制关闭 Windows 全部配置文件防火墙（域、专用、公用）。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法关闭防火墙。")
    if not is_admin():
        return ActionResult(False, "需要管理员权限才能关闭 Windows 防火墙。")

    logs: list[str] = []
    res_netsh = _run_cmd(["netsh", "advfirewall", "set", "allprofiles", "state", "off"], timeout=15)
    if res_netsh.returncode == 0:
        logs.append("已通过 netsh 强制关闭所有配置文件防火墙（域/专用/公用）。")
    else:
        logs.append(f"netsh 关闭返回：{(res_netsh.stderr or res_netsh.stdout).strip()}")

    res_ps = _run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False -ErrorAction SilentlyContinue",
        ],
        timeout=15,
    )
    if res_ps.returncode == 0:
        logs.append("已通过 PowerShell 同步关闭 Domain/Private/Public 防火墙。")

    fw_state = is_firewall_enabled()
    if fw_state is False:
        return ActionResult(True, "已强制关闭 Windows 防火墙。", "\n".join(logs))
    if res_netsh.returncode == 0 or res_ps.returncode == 0:
        return ActionResult(True, "已执行强制关闭 Windows 防火墙命令。", "\n".join(logs))
    return ActionResult(False, "强制关闭 Windows 防火墙失败，请检查权限或组策略限制。", "\n".join(logs))


def force_refresh_group_policy() -> ActionResult:
    """
    强制刷新 Windows 本地与域组策略（gpupdate /force）。
    传入 N 避免策略要求注销或重启时阻塞命令行。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法执行 gpupdate 刷新策略。")

    try:
        res = _run_cmd(["gpupdate", "/force"], timeout=35, input_text="N\nN\n")
    except subprocess.TimeoutExpired:
        return ActionResult(False, "执行 gpupdate /force 超时，请检查网络连接或域控可达性。")
    except Exception as exc:
        return ActionResult(False, f"执行 gpupdate /force 异常：{exc}")

    output = "\n".join(
        line.strip()
        for line in ((res.stdout or "") + "\n" + (res.stderr or "")).splitlines()
        if line.strip()
    )
    if res.returncode == 0:
        return ActionResult(
            True,
            "已强制刷新 Windows 组策略（gpupdate /force）。",
            output,
        )
    return ActionResult(
        False,
        f"强制刷新组策略返回非零状态码（{res.returncode}）。",
        output,
    )


def ensure_firewall_rule(port: int) -> ActionResult:
    """
    为指定端口添加 Windows 防火墙 TCP/UDP 入站放行规则，
    并在默认端口为 3389 时启用系统内置远程桌面规则组。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法配置防火墙。")
    if not is_admin():
        return ActionResult(False, "需要管理员权限才能修改 Windows 防火墙规则。")

    logs: list[str] = []
    fw_enabled = is_firewall_enabled()
    if fw_enabled is False:
        logs.append("检测到 Windows 防火墙当前处于关闭状态，端口默认不受拦截。")

    if port == DEFAULT_RDP_PORT:
        res_group = _run_cmd([
            "netsh", "advfirewall", "firewall", "set", "rule",
            "group=remote desktop", "new", "enable=Yes",
        ])
        if res_group.returncode == 0:
            logs.append("已启用系统内置“远程桌面”防火墙规则组。")
        elif fw_enabled is not False:
            logs.append(f"启用内置规则组返回：{res_group.stdout.strip() or res_group.stderr.strip()}")

    # 清理旧的同端口自定义规则后重建，避免重复规则堆积
    for proto in ("TCP", "UDP"):
        rule_name = f"{CUSTOM_FW_RULE_PREFIX}{port}-{proto}"
        _run_cmd([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}",
        ])
        res_add = _run_cmd([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=allow",
            f"protocol={proto}",
            f"localport={port}",
        ])
        if res_add.returncode != 0:
            if fw_enabled is False:
                logs.append("系统防火墙处于关闭状态且未写入规则（不影响当前连接）。")
                return ActionResult(
                    True,
                    f"系统防火墙已关闭，端口 {port} 当前不受拦截。",
                    "\n".join(logs),
                )
            err = res_add.stderr.strip() or res_add.stdout.strip()
            return ActionResult(False, f"添加 {proto} 端口 {port} 防火墙规则失败：{err}")
        logs.append(f"已添加入站放行规则：{rule_name}（{proto} {port}）")

    return ActionResult(True, f"防火墙已放行端口 {port}（TCP/UDP）。", "\n".join(logs))


def restart_termservice(log_cb: Optional[Callable[[str], None]] = None) -> ActionResult:
    """配置 TermService 为自动启动并重启服务，使配置或端口立即生效。"""
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法操作 TermService 服务。")
    if not is_admin():
        return ActionResult(False, "需要管理员权限才能重启远程桌面服务。")

    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    _run_cmd(["sc", "config", "TermService", "start=", "auto"])
    _log("已将 TermService 设置为自动启动。")

    state, _ = get_termservice_status()
    if state == "RUNNING":
        _log("正在停止 TermService 服务...")
        # 使用 net stop /y 连带停止依赖服务（如 UmRdpService）
        res_stop = _run_cmd(["net", "stop", "TermService", "/y"], timeout=30)
        if res_stop.returncode != 0:
            return ActionResult(
                False,
                f"停止 TermService 失败：{res_stop.stderr.strip() or res_stop.stdout.strip()}",
            )
        time.sleep(1.0)

    _log("正在启动 TermService 及关联远程桌面服务...")
    svc_ok, svc_logs = ensure_rdp_services_running()
    for line in svc_logs:
        _log(line)
    if not svc_ok:
        return ActionResult(False, "部分远程桌面相关服务未能启动，请查看日志详情。", "\n".join(svc_logs))

    return ActionResult(True, "远程桌面全部相关服务已重启并运行。", "\n".join(svc_logs))


def set_rdp_enabled(
    enabled: bool,
    ensure_firewall: bool = True,
    force_disable_firewall: bool = True,
) -> ActionResult:
    """开启或关闭 Windows 远程桌面，并按需配置服务与强制关闭防火墙。"""
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法修改远程桌面设置。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    try:
        _write_reg_dword(TS_REG_PATH, "fDenyTSConnections", 0 if enabled else 1)
    except Exception as exc:
        return ActionResult(False, f"写入注册表 fDenyTSConnections 失败：{exc}")

    if not enabled:
        return ActionResult(True, "已关闭远程桌面（fDenyTSConnections = 1）。")

    details: list[str] = ["已写入注册表允许远程连接（fDenyTSConnections = 0）。"]

    # 确保 WinStation 监听开关与网卡绑定为正常默认值
    try:
        win_station = _read_reg_dword(RDP_TCP_REG_PATH, "fEnableWinStation")
        if win_station is not None and win_station != 1:
            _write_reg_dword(RDP_TCP_REG_PATH, "fEnableWinStation", 1)
            details.append("已修复 RDP-Tcp\\fEnableWinStation = 1（允许监听终端会话）。")
        lan_adapter = _read_reg_dword(RDP_TCP_REG_PATH, "LanAdapter")
        if lan_adapter is not None and lan_adapter != 0:
            _write_reg_dword(RDP_TCP_REG_PATH, "LanAdapter", 0)
            details.append("已修复 RDP-Tcp\\LanAdapter = 0（监听全部网卡）。")
    except Exception:
        pass

    # 若存在组策略 Policies 覆盖项，同步更新以避免策略强制禁用 RDP
    policy_val = _read_reg_dword(TS_POLICY_REG_PATH, "fDenyTSConnections")
    if policy_val is not None and policy_val != 0:
        try:
            _write_reg_dword(TS_POLICY_REG_PATH, "fDenyTSConnections", 0)
            details.append("检测到组策略覆盖项（Policies\\fDenyTSConnections），已同步设为 0。")
        except Exception as exc:
            details.append(f"警告：组策略项 Policies\\fDenyTSConnections={policy_val} 修改失败（{exc}），可能被域控策略锁定。")

    port = _read_reg_dword(RDP_TCP_REG_PATH, "PortNumber") or DEFAULT_RDP_PORT

    # 确保 TermService、SessionEnv、UmRdpService 全部启用并运行
    svc_ok, svc_logs = ensure_rdp_services_running()
    details.extend(svc_logs)
    if not svc_ok:
        return ActionResult(
            False,
            "注册表已开启，但部分远程桌面相关服务未能启动，请查看日志详情。",
            "\n".join(details),
        )

    if not is_port_listening(port):
        svc_res = restart_termservice()
        if not svc_res.success:
            return ActionResult(
                False,
                f"注册表已开启，但重启远程桌面服务失败：{svc_res.message}",
                "\n".join(details),
            )
        details.append("检测到服务运行中但端口未监听，已重启 TermService 及关联服务使端口生效。")

    # 等待端口就绪（最多约 3 秒）
    listening = False
    for _ in range(6):
        if is_port_listening(port):
            listening = True
            break
        time.sleep(0.5)

    if force_disable_firewall:
        fw_off_res = disable_all_firewalls()
        if not fw_off_res.success:
            return ActionResult(False, fw_off_res.message, "\n".join(details))
        details.append(fw_off_res.message)
    elif ensure_firewall:
        fw_res = ensure_firewall_rule(port)
        if not fw_res.success:
            return ActionResult(False, fw_res.message, "\n".join(details))
        details.append(fw_res.message)

    if not listening:
        if is_port_excluded_by_windows(port):
            details.append(f"警告：端口 {port} 位于 Windows 系统排除端口范围（excludedportrange）内，请更换为 33890 等其他端口！")
        else:
            details.append(f"提示：端口 {port} 暂未检测到监听，请检查域组策略或尝试更换常规高位端口（如 33890）。")

    return ActionResult(True, "远程桌面已开启并就绪。", "\n".join(details))


def set_nla_enabled(enabled: bool) -> ActionResult:
    """开启或关闭网络级身份验证（NLA）。"""
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法修改 NLA 设置。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    try:
        _write_reg_dword(RDP_TCP_REG_PATH, "UserAuthentication", 1 if enabled else 0)
        state_text = "已开启" if enabled else "已关闭"
        return ActionResult(True, f"网络级身份验证（NLA）{state_text}。")
    except Exception as exc:
        return ActionResult(False, f"修改 NLA 注册表失败：{exc}")


def set_allow_any_encryption(allow_any: bool = True) -> ActionResult:
    """
    设置远程桌面是否允许任何加密方式连接。

    allow_any=True（兼容模式）：
    - UserAuthentication = 0（关闭强制 NLA）
    - SecurityLayer = 0（使用 RDP 安全层，允许任意加密协商）
    - MinEncryptionLevel = 0（最低加密级别设为 0，允许任何加密方式连接）

    allow_any=False（推荐安全模式）：
    - UserAuthentication = 1（开启 NLA）
    - SecurityLayer = 1（协商模式 Negotiate）
    - MinEncryptionLevel = 2（客户端兼容加密）
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法修改加密策略。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    try:
        if allow_any:
            _write_reg_dword(RDP_TCP_REG_PATH, "UserAuthentication", 0)
            _write_reg_dword(RDP_TCP_REG_PATH, "SecurityLayer", 0)
            _write_reg_dword(RDP_TCP_REG_PATH, "MinEncryptionLevel", 0)
            return ActionResult(
                True,
                "已设置为允许任何加密方式连接（兼容模式）。",
                "已更新：UserAuthentication=0, SecurityLayer=0, MinEncryptionLevel=0",
            )

        _write_reg_dword(RDP_TCP_REG_PATH, "UserAuthentication", 1)
        _write_reg_dword(RDP_TCP_REG_PATH, "SecurityLayer", 1)
        _write_reg_dword(RDP_TCP_REG_PATH, "MinEncryptionLevel", 2)
        return ActionResult(
            True,
            "已恢复推荐的安全加密连接模式。",
            "已更新：UserAuthentication=1, SecurityLayer=1, MinEncryptionLevel=2",
        )
    except Exception as exc:
        return ActionResult(False, f"修改加密与安全层注册表失败：{exc}")


def set_multi_session_enabled(allow_multi: bool) -> ActionResult:
    """
    设置是否允许同一用户/多用户并发远程会话（fSingleSessionPerUser）。
    allow_multi=True -> 0（允许并发）；allow_multi=False -> 1（单会话限制）。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法修改多会话设置。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    try:
        _write_reg_dword(TS_REG_PATH, "fSingleSessionPerUser", 0 if allow_multi else 1)
        desc = (
            "已开启多用户/同账号并发远程会话（fSingleSessionPerUser = 0）。"
            if allow_multi
            else "已恢复单用户单会话限制（fSingleSessionPerUser = 1）。"
        )
        return ActionResult(True, desc)
    except Exception as exc:
        return ActionResult(False, f"修改 fSingleSessionPerUser 失败：{exc}")


def validate_account_name(account: str) -> tuple[bool, str, str]:
    """
    校验网域/本地账号名称格式。

    支持：DOMAIN\\username、username@domain.com、username 或 DOMAIN\\Domain Users。
    过滤可能导致命令注入的危险字符。
    """
    cleaned = str(account).strip()
    if not cleaned:
        return False, "", "请输入要加入远程桌面组的账号名称（例如：CORP\\zhangsan）。"

    # 允许字母、数字、常见域名/账号符号（\ @ . _ - 空格）
    if not re.fullmatch(r"[A-Za-z0-9_.@\\\- ]{1,128}", cleaned):
        return (
            False,
            "",
            "账号名称包含非法字符，仅支持字母、数字及 \\ @ . _ - 空格。",
        )
    return True, cleaned, ""


def get_domain_info() -> tuple[bool, str]:
    """检测当前 Windows 主机是否已加入域及所属域/工作组名称。"""
    if not is_windows():
        return False, "WORKGROUP"

    try:
        res = _run_cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "$cs = Get-CimInstance Win32_ComputerSystem; \"$($cs.PartOfDomain)|$($cs.Domain)\"",
            ],
            timeout=10,
        )
        if res.returncode == 0 and "|" in res.stdout:
            part_str, dom = res.stdout.strip().splitlines()[-1].split("|", 1)
            return part_str.strip().lower() == "true", dom.strip() or "UNKNOWN"
    except Exception:
        pass

    env_domain = os.environ.get("USERDNSDOMAIN") or os.environ.get("USERDOMAIN") or "WORKGROUP"
    return bool(os.environ.get("USERDNSDOMAIN")), env_domain


def get_rdp_group_members() -> list[str]:
    """
    获取本地“Remote Desktop Users”（SID: S-1-5-32-555）组成员列表。
    通过 SID 查询可兼容中英文版 Windows。
    """
    if not is_windows():
        return []

    try:
        res = _run_cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction Stop).Name",
            ],
            timeout=10,
        )
        if res.returncode == 0:
            return [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except Exception:
        pass

    # 回退使用 net localgroup
    try:
        res = _run_cmd(["net", "localgroup", "Remote Desktop Users"], timeout=10)
        if res.returncode == 0:
            lines = res.stdout.splitlines()
            members: list[str] = []
            in_members = False
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("---"):
                    in_members = True
                    continue
                if in_members:
                    if not stripped or "命令成功完成" in stripped or "completed successfully" in stripped.lower():
                        continue
                    members.append(stripped)
            return members
    except Exception:
        pass

    return []


def add_user_to_rdp_group(account: str) -> ActionResult:
    """将网域用户或本地用户加入 Remote Desktop Users（SID: S-1-5-32-555）组。"""
    ok, cleaned, err = validate_account_name(account)
    if not ok:
        return ActionResult(False, err)

    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法操作本地用户组。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    # PowerShell 单引号转义后通过 SID 添加，兼容中英文系统及 UPN/域格式
    ps_escaped = cleaned.replace("'", "''")
    res = _run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            f"Add-LocalGroupMember -SID 'S-1-5-32-555' -Member '{ps_escaped}' -ErrorAction Stop",
        ],
        timeout=15,
    )
    if res.returncode == 0:
        return ActionResult(True, f"已将账号 {cleaned} 加入远程桌面组（Remote Desktop Users）。")

    err_text = (res.stderr or res.stdout or "").strip()
    if "already a member" in err_text.lower() or "已是" in err_text:
        return ActionResult(True, f"账号 {cleaned} 已在远程桌面组中，无需重复添加。")

    # 兼容不支持 LocalAccounts 模块的旧版 Windows，回退到 net localgroup
    if "not recognized" in err_text.lower() or "无法将" in err_text:
        net_res = _run_cmd(["net", "localgroup", "Remote Desktop Users", cleaned, "/add"], timeout=15)
        if net_res.returncode == 0:
            return ActionResult(True, f"已将账号 {cleaned} 加入远程桌面组（Remote Desktop Users）。")
        net_err = (net_res.stderr or net_res.stdout or "").strip()
        if "1378" in net_err or "already a member" in net_err.lower() or "已是" in net_err:
            return ActionResult(True, f"账号 {cleaned} 已在远程桌面组中，无需重复添加。")
        return ActionResult(False, f"加入远程桌面组失败：{net_err}")

    return ActionResult(False, f"加入远程桌面组失败：{err_text}")


def remove_user_from_rdp_group(account: str) -> ActionResult:
    """从 Remote Desktop Users（SID: S-1-5-32-555）组中移除指定成员。"""
    ok, cleaned, err = validate_account_name(account)
    if not ok:
        return ActionResult(False, err)

    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法操作本地用户组。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    ps_escaped = cleaned.replace("'", "''")
    res = _run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            f"Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member '{ps_escaped}' -ErrorAction Stop",
        ],
        timeout=15,
    )
    if res.returncode == 0:
        return ActionResult(True, f"已将账号 {cleaned} 从远程桌面组移除。")

    err_text = (res.stderr or res.stdout or "").strip()
    if "not recognized" in err_text.lower() or "无法将" in err_text:
        net_res = _run_cmd(["net", "localgroup", "Remote Desktop Users", cleaned, "/delete"], timeout=15)
        if net_res.returncode == 0:
            return ActionResult(True, f"已将账号 {cleaned} 从远程桌面组移除。")
        return ActionResult(False, f"移除成员失败：{(net_res.stderr or net_res.stdout or '').strip()}")

    return ActionResult(False, f"移除成员失败：{err_text}")


def probe_rdp_handshake(host: str = "127.0.0.1", port: int = DEFAULT_RDP_PORT, timeout: float = 2.0) -> tuple[bool, str]:
    """
    向目标主机和端口发送标准 RDP X.224 Connection Request 握手包，
    验证目标端口不仅在监听，且确实由 Windows RDP 服务响应。
    """
    # TPKT (4 bytes) + X.224 CR (7 bytes) + RDP_NEG_REQ (8 bytes, 请求协议 0x03 = TLS|Standard)
    x224_cr = bytes.fromhex("030000130ee000000000000100080003000000")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.sendall(x224_cr)
            resp = sock.recv(64)
    except OSError as exc:
        return False, f"TCP 连接 {host}:{port} 失败：{exc}"

    if len(resp) < 7 or resp[0] != 0x03 or resp[1] != 0x00:
        return False, f"端口 {port} 已连通，但返回数据不符合 RDP TPKT 协议（可能被其他程序占用）。"

    pdu_type = resp[5]
    if pdu_type != 0xD0:
        return False, f"收到非预期的 X.224 响应类型（0x{pdu_type:02x}），目标可能不是正常 RDP 服务。"

    # 若包含 RDP_NEG_RSP (type == 0x02) 或 RDP_NEG_FAILURE (type == 0x03)
    if len(resp) >= 19:
        neg_type = resp[11]
        if neg_type == 0x02:
            proto = int.from_bytes(resp[15:19], "little")
            proto_map = {0: "标准 RDP 加密", 1: "TLS/SSL", 2: "CredSSP (NLA)", 3: "TLS + CredSSP"}
            return True, f"RDP 协议握手成功（协商模式：{proto_map.get(proto, f'0x{proto:x}')}）。"
        if neg_type == 0x03:
            fail_code = int.from_bytes(resp[15:19], "little")
            return True, f"RDP 服务已响应握手，但要求特定安全策略（协商提示码：0x{fail_code:x}）。"

    return True, "RDP X.224 协议握手成功，服务响应正常。"


def test_rdp_readiness() -> ActionResult:
    """
    综合测试本机远程桌面是否已成功开启并可正常响应连接。
    """
    st = detect_rdp_status()
    if not st.is_windows:
        return ActionResult(False, "当前非 Windows 系统，无法执行本机 RDP 开启状态实测。")

    checks: list[str] = []
    all_ok = True

    if st.rdp_enabled is True:
        checks.append("[通过] 注册表已允许远程连接（fDenyTSConnections = 0）")
    else:
        all_ok = False
        checks.append("[失败] 注册表未开启远程桌面（fDenyTSConnections != 0）")

    if st.service_state == "RUNNING":
        checks.append(f"[通过] TermService 服务正在运行（启动类型：{st.service_start_type}）")
    else:
        all_ok = False
        checks.append(f"[失败] TermService 服务未运行（当前状态：{st.service_state}）")

    if st.firewall_enabled is False:
        checks.append(f"[通过] Windows 防火墙当前已关闭（端口 {st.port} 不受防火墙拦截）")
    elif st.firewall_allowed is True:
        checks.append(f"[通过] Windows 防火墙已放行端口 {st.port}")
    elif st.firewall_allowed is False:
        all_ok = False
        checks.append(f"[警告] Windows 防火墙已开启，但未检测到端口 {st.port} 的入站放行规则")
    else:
        checks.append(f"[提示] 未能确认端口 {st.port} 的防火墙规则状态")

    target_port = st.port or DEFAULT_RDP_PORT
    handshake_ok, handshake_msg = probe_rdp_handshake("127.0.0.1", target_port)
    if handshake_ok:
        checks.append(f"[通过] {handshake_msg}")
    else:
        all_ok = False
        checks.append(f"[失败] {handshake_msg}")
        if st.service_state == "RUNNING":
            checks.append(
                "[排查建议] TermService 已运行但端口未监听：请检查端口是否位于系统排除范围"
                "（excludedportrange）或域组策略限制，也可尝试更换常规高位端口（如 33890）。"
            )

    summary = (
        f"远程桌面自检通过！端口 {target_port} 已就绪，可接收远程连接。"
        if all_ok
        else "远程桌面自检未完全通过，请查看下方详情排查。"
    )
    return ActionResult(all_ok, summary, "\n".join(checks))


def launch_mstsc_test(target_host: Optional[str] = None, port: Optional[int] = None) -> ActionResult:
    """
    调用 Windows 自带 mstsc.exe 发起本机远程连接画面测试。
    默认优先使用 127.0.0.2（可避免 mstsc 对 127.0.0.1 的同机回环拦截）。
    """
    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法启动 mstsc.exe。")

    use_port = port or _read_reg_dword(RDP_TCP_REG_PATH, "PortNumber") or DEFAULT_RDP_PORT
    use_host = (target_host or "127.0.0.2").strip()
    target = f"{use_host}:{use_port}"

    try:
        subprocess.Popen(["mstsc.exe", f"/v:{target}"])
        return ActionResult(
            True,
            f"已启动远程桌面连接窗口测试画面：{target}",
            "若出现输入凭据或桌面画面，说明本机 RDP 监听与画面渲染通道正常。",
        )
    except Exception as exc:
        return ActionResult(False, f"启动 mstsc.exe 失败：{exc}")


def change_rdp_port(
    new_port: int,
    add_firewall: bool = True,
    restart_service: bool = True,
    log_cb: Optional[Callable[[str], None]] = None,
) -> ActionResult:
    """
    修改 Windows 远程桌面端口。

    流程：
    1. 校验端口范围与占用状态；
    2. 写入注册表 PortNumber；
    3. 自动放行新端口防火墙（推荐，防止改端口后失联）；
    4. 按需重启 TermService 使新端口立即生效。
    """
    ok, valid_port, warn = validate_port(str(new_port))
    if not ok or valid_port is None:
        return ActionResult(False, warn)

    if not is_windows():
        return ActionResult(False, "当前非 Windows 系统，无法修改 Windows 注册表端口。")
    if not is_admin():
        return ActionResult(False, "请先以管理员身份运行本工具。")

    current_port = _read_reg_dword(RDP_TCP_REG_PATH, "PortNumber")
    if is_port_excluded_by_windows(valid_port):
        return ActionResult(
            False,
            f"端口 {valid_port} 位于 Windows 系统保留排除端口范围（excludedportrange）内，无法绑定监听，请更换其他端口（如 33890）。",
        )
    if current_port != valid_port and is_port_in_use(valid_port):
        return ActionResult(
            False,
            f"端口 {valid_port} 已被本机其他程序占用，请更换其他端口。",
        )

    details: list[str] = []
    if warn:
        details.append(warn)

    try:
        _write_reg_dword(RDP_TCP_REG_PATH, "PortNumber", valid_port)
        details.append(f"已更新注册表端口 PortNumber = {valid_port}。")
    except Exception as exc:
        return ActionResult(False, f"写入注册表端口失败：{exc}")

    if add_firewall:
        fw_res = ensure_firewall_rule(valid_port)
        if not fw_res.success:
            return ActionResult(
                False,
                f"注册表端口已修改，但防火墙配置失败：{fw_res.message}",
                "\n".join(details),
            )
        details.append(fw_res.message)

    if restart_service:
        svc_res = restart_termservice(log_cb=log_cb)
        if not svc_res.success:
            return ActionResult(
                False,
                f"端口已写入注册表，但重启服务失败：{svc_res.message}",
                "\n".join(details),
            )
        details.append(svc_res.message)
        return ActionResult(
            True,
            f"远程桌面端口已修改为 {valid_port} 并已生效。",
            "\n".join(details),
        )

    return ActionResult(
        True,
        f"远程桌面端口已写入为 {valid_port}（需重启 TermService 服务或重启电脑后生效）。",
        "\n".join(details),
    )
