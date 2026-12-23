"""
RDP Wrapper（stascorp/rdpwrap）集成管理模块。

功能涵盖：
1. 检测 RDP Wrapper 安装状态、ServiceDll 注册表指向及核心文件完整性；
2. 读取本机 termsrv.dll 版本号并校验 rdpwrap.ini 是否已适配；
3. 一键下载安装官方 RDPWrap-v1.6.2.zip 或卸载还原原生 termsrv.dll；
4. 一键在线更新社区最新 rdpwrap.ini（解决 Windows 更新后 Not supported 问题）；
5. 切换单/多用户并发会话模式（fSingleSessionPerUser）；
6. 启动 RDPCheck.exe / RDPConf.exe 进行本地测试与诊断。
"""

from __future__ import annotations

import ctypes
import io
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from typing import Callable, Optional

import rdp_manager as rdp

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]


RDPWRAP_INSTALL_DIR = r"C:\Program Files\RDP Wrapper"
TERMSRV_SVC_PARAM_REG = r"SYSTEM\CurrentControlSet\Services\TermService\Parameters"
RDPWRAP_RELEASE_ZIP_URL = (
    "https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip"
)
RDPWRAP_INI_URLS = (
    "https://raw.githubusercontent.com/sebaxakerhtc/rdpwrap.ini/master/rdpwrap.ini",
    "https://cdn.jsdelivr.net/gh/sebaxakerhtc/rdpwrap.ini@master/rdpwrap.ini",
    "https://ghfast.top/https://raw.githubusercontent.com/sebaxakerhtc/rdpwrap.ini/master/rdpwrap.ini",
)


def _resolve_bundled_file(rel_path: str) -> str:
    """解析内置资源路径（兼容源码与 PyInstaller 单文件解包目录）。"""
    base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, rel_path)


@dataclass
class RdpWrapStatus:
    """RDP Wrapper 运行与适配状态快照。"""

    installed: bool
    service_dll: str
    using_rdpwrap: bool
    termsrv_version: str
    ini_exists: bool
    ini_supported: Optional[bool]
    ini_auto_adapted: bool
    single_session_per_user: Optional[bool]
    has_rdpcheck: bool
    has_rdpconf: bool
    install_dir: str = RDPWRAP_INSTALL_DIR


def _read_reg_str(subkey: str, value_name: str) -> str:
    """读取 HKLM 注册表字符串值。"""
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val)
    except OSError:
        return ""


def _write_reg_expand_str(subkey: str, value_name: str, value: str) -> None:
    """写入 HKLM 注册表 REG_EXPAND_SZ 值。"""
    if winreg is None:
        raise RuntimeError("当前平台不支持 Windows 注册表操作。")
    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        subkey,
        0,
        winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
    ) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_EXPAND_SZ, value)


def get_file_version_windows(file_path: str) -> str:
    """读取 Windows PE 文件（如 termsrv.dll）的精确版本号。"""
    if not rdp.is_windows() or not os.path.exists(file_path):
        return ""

    # 优先使用 Win32 API GetFileVersionInfoW，避免 PowerShell 启动开销
    try:
        size = ctypes.windll.version.GetFileVersionInfoSizeW(file_path, None)
        if size > 0:
            buf = ctypes.create_string_buffer(size)
            if ctypes.windll.version.GetFileVersionInfoW(file_path, 0, size, buf):
                ptr = ctypes.c_void_p()
                length = ctypes.c_uint()
                if ctypes.windll.version.VerQueryValueW(
                    buf, "\\", ctypes.byref(ptr), ctypes.byref(length)
                ):
                    class VS_FIXEDFILEINFO(ctypes.Structure):
                        _fields_ = [
                            ("dwSignature", ctypes.c_uint32),
                            ("dwStrucVersion", ctypes.c_uint32),
                            ("dwFileVersionMS", ctypes.c_uint32),
                            ("dwFileVersionLS", ctypes.c_uint32),
                            ("dwProductVersionMS", ctypes.c_uint32),
                            ("dwProductVersionLS", ctypes.c_uint32),
                            ("dwFileFlagsMask", ctypes.c_uint32),
                            ("dwFileFlags", ctypes.c_uint32),
                            ("dwFileOS", ctypes.c_uint32),
                            ("dwFileType", ctypes.c_uint32),
                            ("dwFileSubtype", ctypes.c_uint32),
                            ("dwFileDateMS", ctypes.c_uint32),
                            ("dwFileDateLS", ctypes.c_uint32),
                        ]

                    info = ctypes.cast(ptr, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
                    return (
                        f"{info.dwFileVersionMS >> 16}.{info.dwFileVersionMS & 0xFFFF}."
                        f"{info.dwFileVersionLS >> 16}.{info.dwFileVersionLS & 0xFFFF}"
                    )
    except Exception:
        pass

    return ""


def check_ini_supports_version(ini_path: str, termsrv_version: str) -> Optional[bool]:
    """检查 rdpwrap.ini 是否包含对应 termsrv.dll 版本的配置段（如 [10.0.19041.3636]）。"""
    if not termsrv_version or not os.path.exists(ini_path):
        return None
    try:
        with open(ini_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        pattern = re.compile(rf"^\[{re.escape(termsrv_version)}\]\s*$", re.MULTILINE)
        return bool(pattern.search(content))
    except OSError:
        return None


def is_version_auto_adapted(ini_path: str, termsrv_version: str) -> bool:
    """判断 rdpwrap.ini 中的版本段是否由自动适配生成（而非社区官方精确收录）。"""
    if not termsrv_version or not os.path.exists(ini_path):
        return False
    try:
        with open(ini_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        marker = f"; Auto-adapted by NovaRDP"
        pattern = re.compile(
            rf"{re.escape(marker)}[^\n]*\n\[{re.escape(termsrv_version)}\]\s*$",
            re.MULTILINE,
        )
        return bool(pattern.search(content))
    except OSError:
        return False


def _parse_version_tuple(ver: str) -> Optional[tuple[int, int, int, int]]:
    """将四段式版本号解析为整数元组。"""
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", ver.strip())
    if not m:
        return None
    return tuple(int(g) for g in m.groups())  # type: ignore[return-value]


def _extract_ini_section(content: str, section_name: str) -> Optional[str]:
    """提取 rdpwrap.ini 中指定节（如 10.0.17763.9376-SLInit）的正文内容。"""
    target_header = f"[{section_name}]"
    lines: list[str] = []
    in_sec = False
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if stripped == target_header:
            in_sec = True
            continue
        if in_sec:
            if stripped.startswith("[") and stripped.endswith("]"):
                break
            lines.append(raw_line)
    body = "\n".join(lines).strip()
    return body if (in_sec and body) else None


def find_closest_version_section(content: str, target_version: str) -> Optional[tuple[str, str]]:
    """
    在 rdpwrap.ini 内容中查找与目标 termsrv.dll 版本最接近的适配配置段。
    优先匹配相同 (major, minor, build) 分支，其次匹配相近 build。
    """
    target_tuple = _parse_version_tuple(target_version)
    if target_tuple is None:
        return None

    sections: dict[str, str] = {}
    current_ver: Optional[str] = None
    current_lines: list[str] = []

    for line in content.splitlines():
        sec_m = re.match(r"^\[(\d+\.\d+\.\d+\.\d+)\]\s*$", line.strip())
        if sec_m:
            if current_ver and current_lines:
                sections[current_ver] = "\n".join(current_lines).strip()
            current_ver = sec_m.group(1)
            current_lines = []
        elif line.strip().startswith("[") and line.strip().endswith("]"):
            if current_ver and current_lines:
                sections[current_ver] = "\n".join(current_lines).strip()
            current_ver = None
            current_lines = []
        elif current_ver is not None:
            current_lines.append(line)

    if current_ver and current_lines:
        sections[current_ver] = "\n".join(current_lines).strip()

    best_ver: Optional[str] = None
    best_score: Optional[tuple[int, int, int, int]] = None
    t_maj, t_min, t_bld, t_rev = target_tuple

    for ver, body in sections.items():
        vt = _parse_version_tuple(ver)
        if vt is None or not body or "SingleUser" not in body:
            continue
        v_maj, v_min, v_bld, v_rev = vt
        if (v_maj, v_min) != (t_maj, t_min):
            continue
        # 优先同 build（diff_bld == 0），其次 build 差值最小，最后 rev 差值最小
        score = (0 if v_bld == t_bld else 1, abs(v_bld - t_bld), abs(v_rev - t_rev), -v_rev)
        if best_score is None or score < best_score:
            best_score = score
            best_ver = ver

    if best_ver is None:
        return None
    return best_ver, sections[best_ver]


def auto_adapt_termsrv_version(
    install_dir: str = RDPWRAP_INSTALL_DIR,
    termsrv_version: Optional[str] = None,
    log_cb: Optional[Callable[[str], None]] = None,
) -> rdp.ActionResult:
    """
    自动适配当前系统的 termsrv.dll 版本：
    若 rdpwrap.ini 中尚未收录该精确版本，自动基于同分支最接近版本生成适配段并重启生效。
    """
    if not rdp.is_windows() and termsrv_version is None:
        return rdp.ActionResult(False, "当前非 Windows 系统，无法读取本机 termsrv.dll 版本。")
    if not rdp.is_admin():
        return rdp.ActionResult(False, "请先以管理员身份运行本工具。")

    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    os.makedirs(install_dir, exist_ok=True)
    ini_path = os.path.join(install_dir, "rdpwrap.ini")

    if not os.path.exists(ini_path):
        bundled_ini = _resolve_bundled_file(os.path.join("assets", "rdpwrap.ini"))
        if os.path.exists(bundled_ini):
            shutil.copy2(bundled_ini, ini_path)
            _log("已释放内置基础 rdpwrap.ini。")
        else:
            return rdp.ActionResult(False, "未找到 rdpwrap.ini，请先安装或更新 rdpwrap.ini。")

    ver = termsrv_version
    if not ver:
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        ver = get_file_version_windows(os.path.join(sys_root, "System32", "termsrv.dll"))
    if not ver:
        return rdp.ActionResult(False, "无法读取本机 termsrv.dll 版本号。")

    with open(ini_path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    has_main = check_ini_supports_version(ini_path, ver) is True
    has_slinit = check_ini_supports_version(ini_path, f"{ver}-SLInit") is True
    if has_main and has_slinit:
        return rdp.ActionResult(True, f"当前系统版本 {ver}（含 SLInit）已在 rdpwrap.ini 中适配，无需重复添加。")

    matched = find_closest_version_section(content, ver)
    if matched is None:
        return rdp.ActionResult(False, f"未能找到与 {ver} 相近的基准配置段，请先更新最新版 rdpwrap.ini。")

    base_ver, base_body = matched
    base_slinit_body = _extract_ini_section(content, f"{base_ver}-SLInit")
    _log(f"正在基于最接近版本 [{base_ver}] 生成 [{ver}] 与 [{ver}-SLInit] 适配段...")

    shutil.copy2(ini_path, ini_path + ".bak")
    rdp._run_cmd(["net", "stop", "TermService", "/y"], timeout=25)
    time.sleep(0.6)

    append_chunks: list[str] = []
    if not has_main:
        append_chunks.append(
            f"\r\n; Auto-adapted by NovaRDP from [{base_ver}]\r\n"
            f"[{ver}]\r\n"
            + base_body.replace("\r\n", "\n").replace("\n", "\r\n")
            + "\r\n"
        )
    if not has_slinit and base_slinit_body:
        append_chunks.append(
            f"\r\n; Auto-adapted by NovaRDP from [{base_ver}-SLInit]\r\n"
            f"[{ver}-SLInit]\r\n"
            + base_slinit_body.replace("\r\n", "\n").replace("\n", "\r\n")
            + "\r\n"
        )

    if append_chunks:
        with open(ini_path, "ab") as f:
            f.write("".join(append_chunks).encode("utf-8"))

    inst_exe = os.path.join(install_dir, "RDPWInst.exe")
    if os.path.exists(inst_exe):
        rdp._run_cmd([inst_exe, "-r"], timeout=30)
    svc_res = rdp.restart_termservice(log_cb=log_cb)
    return rdp.ActionResult(
        True,
        f"已自动适配 TermService 版本 {ver}（含 SLInit，参考基准：[{base_ver}]）！",
        svc_res.details,
    )


def detect_rdpwrap_status(install_dir: str = RDPWRAP_INSTALL_DIR) -> RdpWrapStatus:
    """检测 RDP Wrapper 安装状态、termsrv.dll 版本适配及并发会话配置。"""
    if not rdp.is_windows():
        return RdpWrapStatus(
            installed=False,
            service_dll="",
            using_rdpwrap=False,
            termsrv_version="",
            ini_exists=False,
            ini_supported=None,
            ini_auto_adapted=False,
            single_session_per_user=None,
            has_rdpcheck=False,
            has_rdpconf=False,
            install_dir=install_dir,
        )

    dll_path = os.path.join(install_dir, "rdpwrap.dll")
    ini_path = os.path.join(install_dir, "rdpwrap.ini")
    inst_path = os.path.join(install_dir, "RDPWInst.exe")
    check_path = os.path.join(install_dir, "RDPCheck.exe")
    conf_path = os.path.join(install_dir, "RDPConf.exe")

    service_dll = _read_reg_str(TERMSRV_SVC_PARAM_REG, "ServiceDll")
    using_rdpwrap = "rdpwrap.dll" in service_dll.lower()
    installed = os.path.exists(dll_path) or os.path.exists(inst_path)

    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    termsrv_path = os.path.join(sys_root, "System32", "termsrv.dll")
    termsrv_version = get_file_version_windows(termsrv_path)
    ini_exists = os.path.exists(ini_path)
    ini_supported = check_ini_supports_version(ini_path, termsrv_version) if ini_exists else None
    ini_auto_adapted = is_version_auto_adapted(ini_path, termsrv_version) if ini_supported else False

    single_val = rdp._read_reg_dword(rdp.TS_REG_PATH, "fSingleSessionPerUser")
    single_session = None if single_val is None else (single_val != 0)

    return RdpWrapStatus(
        installed=installed,
        service_dll=service_dll,
        using_rdpwrap=using_rdpwrap,
        termsrv_version=termsrv_version,
        ini_exists=ini_exists,
        ini_supported=ini_supported,
        ini_auto_adapted=ini_auto_adapted,
        single_session_per_user=single_session,
        has_rdpcheck=os.path.exists(check_path),
        has_rdpconf=os.path.exists(conf_path),
        install_dir=install_dir,
    )


def set_multi_session_enabled(allow_multi: bool) -> rdp.ActionResult:
    """
    设置是否允许同一用户多会话并发连接（fSingleSessionPerUser）。
    allow_multi=True -> 0（允许并发）；allow_multi=False -> 1（单会话）。
    """
    if not rdp.is_windows():
        return rdp.ActionResult(False, "当前非 Windows 系统，无法修改多会话设置。")
    if not rdp.is_admin():
        return rdp.ActionResult(False, "请先以管理员身份运行本工具。")

    try:
        rdp._write_reg_dword(rdp.TS_REG_PATH, "fSingleSessionPerUser", 0 if allow_multi else 1)
        desc = "已开启多用户/同账号并发远程会话（fSingleSessionPerUser = 0）。" if allow_multi else "已恢复单用户单会话限制（fSingleSessionPerUser = 1）。"
        return rdp.ActionResult(True, desc)
    except Exception as exc:
        return rdp.ActionResult(False, f"修改 fSingleSessionPerUser 失败：{exc}")


def _download_bytes(url: str, timeout: int = 25) -> bytes:
    """从指定 URL 下载字节数据。"""
    req = urllib.request.Request(url, headers={"User-Agent": "NovaRDP-Manager/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def update_rdpwrap_ini(
    install_dir: str = RDPWRAP_INSTALL_DIR,
    log_cb: Optional[Callable[[str], None]] = None,
) -> rdp.ActionResult:
    """
    在线下载社区最新 rdpwrap.ini 并更新至安装目录，随后重启 TermService 使适配生效。
    """
    if not rdp.is_windows():
        return rdp.ActionResult(False, "当前非 Windows 系统，无法更新 rdpwrap.ini。")
    if not rdp.is_admin():
        return rdp.ActionResult(False, "请先以管理员身份运行本工具。")

    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    os.makedirs(install_dir, exist_ok=True)
    ini_data: Optional[bytes] = None
    used_url = ""
    last_err = ""

    for url in RDPWRAP_INI_URLS:
        try:
            _log(f"正在下载最新 rdpwrap.ini：{url}")
            data = _download_bytes(url, timeout=25)
            if b"[Main]" in data and len(data) > 1024:
                ini_data = data
                used_url = url
                break
            last_err = "下载的文件内容格式无效"
        except Exception as exc:
            last_err = str(exc)

    if ini_data is None:
        bundled_ini = _resolve_bundled_file(os.path.join("assets", "rdpwrap.ini"))
        if os.path.exists(bundled_ini):
            with open(bundled_ini, "rb") as f:
                bundled_bytes = f.read()
            if b"[Main]" in bundled_bytes and len(bundled_bytes) > 1024:
                ini_data = bundled_bytes
                used_url = "程序内置离线版 (assets/rdpwrap.ini)"
                _log(f"在线下载不可用（{last_err}），已自动切换为程序内置最新版 rdpwrap.ini。")

    if ini_data is None:
        return rdp.ActionResult(False, f"下载最新 rdpwrap.ini 失败：{last_err}")

    ini_path = os.path.join(install_dir, "rdpwrap.ini")
    if os.path.exists(ini_path):
        shutil.copy2(ini_path, ini_path + ".bak")

    _log("正在停止 TermService 以替换 rdpwrap.ini...")
    rdp._run_cmd(["net", "stop", "TermService", "/y"], timeout=25)
    time.sleep(0.8)

    with open(ini_path, "wb") as f:
        f.write(ini_data)

    svc_res = rdp.restart_termservice(log_cb=log_cb)
    st = detect_rdpwrap_status(install_dir)
    if st.ini_supported is True:
        return rdp.ActionResult(
            True,
            f"已更新最新 rdpwrap.ini，当前系统版本 {st.termsrv_version} 已适配！",
            f"更新源：{used_url}\n{svc_res.details}",
        )
    if st.termsrv_version:
        _log(f"最新 ini 中未直接收录 {st.termsrv_version}，正在尝试自动适配...")
        adapt_res = auto_adapt_termsrv_version(
            install_dir=install_dir,
            termsrv_version=st.termsrv_version,
            log_cb=log_cb,
        )
        if adapt_res.success:
            return rdp.ActionResult(
                True,
                f"已更新 rdpwrap.ini 并自动适配 {st.termsrv_version}！",
                f"更新源：{used_url}\n{adapt_res.message}\n{adapt_res.details}",
            )
    return rdp.ActionResult(
        True,
        f"已更新 rdpwrap.ini（来源：{used_url}），但当前 termsrv.dll ({st.termsrv_version}) 暂未在列表中找到匹配段。",
        svc_res.details,
    )


def install_rdpwrap(
    install_dir: str = RDPWRAP_INSTALL_DIR,
    log_cb: Optional[Callable[[str], None]] = None,
) -> rdp.ActionResult:
    """
    下载官方 RDPWrap-v1.6.2.zip 并安装，同时自动开启多会话支持与更新最新 rdpwrap.ini。
    """
    if not rdp.is_windows():
        return rdp.ActionResult(False, "当前非 Windows 系统，无法安装 RDP Wrapper。")
    if not rdp.is_admin():
        return rdp.ActionResult(False, "请先以管理员身份运行本工具。")

    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    os.makedirs(install_dir, exist_ok=True)
    inst_exe = os.path.join(install_dir, "RDPWInst.exe")
    dll_file = os.path.join(install_dir, "rdpwrap.dll")

    if not (os.path.exists(inst_exe) and os.path.exists(dll_file)):
        local_zip = os.path.join(
            os.path.dirname(os.path.abspath(sys.argv[0])), "RDPWrap-v1.6.2.zip"
        )
        zip_bytes: Optional[bytes] = None
        if os.path.exists(local_zip):
            _log(f"检测到本地离线安装包：{local_zip}")
            with open(local_zip, "rb") as f:
                zip_bytes = f.read()
        else:
            _log(f"正在下载官方 RDPWrap v1.6.2：{RDPWRAP_RELEASE_ZIP_URL}")
            try:
                zip_bytes = _download_bytes(RDPWRAP_RELEASE_ZIP_URL, timeout=40)
            except Exception as exc:
                return rdp.ActionResult(
                    False,
                    f"下载 RDPWrap-v1.6.2.zip 失败（若为内网离线环境，可将 RDPWrap-v1.6.2.zip 放到本程序同目录后重试）：{exc}",
                )

        try:
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                zf.extractall(install_dir)
            _log(f"已解压 RDP Wrapper 到 {install_dir}")
        except Exception as exc:
            return rdp.ActionResult(
                False,
                f"解压 RDPWrap-v1.6.2.zip 失败（若被杀软拦截请临时放行）：{exc}",
            )

    if not os.path.exists(inst_exe):
        return rdp.ActionResult(False, f"安装目录未找到 RDPWInst.exe：{install_dir}")

    _log("正在执行 RDPWInst.exe -i -o 安装服务...")
    res_inst = rdp._run_cmd([inst_exe, "-i", "-o"], timeout=45)
    inst_out = (res_inst.stderr or res_inst.stdout or "").strip()
    if res_inst.returncode != 0:
        if "already installed" in inst_out.lower():
            _log("检测到 RDP Wrapper 已安装，正在先卸载清理后重新安装修复...")
            rdp._run_cmd([inst_exe, "-u"], timeout=30)
            time.sleep(0.6)
            res_reinst = rdp._run_cmd([inst_exe, "-i", "-o"], timeout=45)
            if res_reinst.returncode != 0:
                re_out = (res_reinst.stderr or res_reinst.stdout or "").strip()
                if "already installed" not in re_out.lower():
                    return rdp.ActionResult(False, f"RDPWInst.exe 修复重装失败：{re_out}")
        else:
            return rdp.ActionResult(False, f"RDPWInst.exe 安装失败：{inst_out}")

    # 开启多会话并发
    set_multi_session_enabled(True)

    # 若当前 rdpwrap.ini 已官方精确适配本机版本，则保留不覆盖；否则拉取最新 ini 并适配
    cur_st = detect_rdpwrap_status(install_dir)
    if cur_st.ini_supported is True and not cur_st.ini_auto_adapted:
        rdp._run_cmd([inst_exe, "-r"], timeout=30)
        rdp.ensure_rdp_services_running(log_cb=log_cb)
        return rdp.ActionResult(
            True,
            f"RDP Wrapper 安装完成！当前系统版本 {cur_st.termsrv_version} 已适配。",
            f"安装目录：{install_dir}",
        )

    ini_res = update_rdpwrap_ini(install_dir=install_dir, log_cb=log_cb)
    return rdp.ActionResult(
        True,
        "RDP Wrapper 安装并配置完成！",
        f"安装目录：{install_dir}\n{ini_res.message}",
    )


def uninstall_rdpwrap(
    install_dir: str = RDPWRAP_INSTALL_DIR,
    log_cb: Optional[Callable[[str], None]] = None,
) -> rdp.ActionResult:
    """卸载 RDP Wrapper 并还原 TermService 使用系统原生 termsrv.dll。"""
    if not rdp.is_windows():
        return rdp.ActionResult(False, "当前非 Windows 系统，无法卸载 RDP Wrapper。")
    if not rdp.is_admin():
        return rdp.ActionResult(False, "请先以管理员身份运行本工具。")

    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    inst_exe = os.path.join(install_dir, "RDPWInst.exe")
    if os.path.exists(inst_exe):
        _log("正在执行 RDPWInst.exe -u 卸载...")
        rdp._run_cmd([inst_exe, "-u"], timeout=30)

    try:
        _write_reg_expand_str(
            TERMSRV_SVC_PARAM_REG, "ServiceDll", r"%SystemRoot%\System32\termsrv.dll"
        )
    except Exception as exc:
        return rdp.ActionResult(False, f"还原 ServiceDll 注册表失败：{exc}")

    svc_res = rdp.restart_termservice(log_cb=log_cb)
    return rdp.ActionResult(
        True,
        "已卸载 RDP Wrapper 并还原系统原生 termsrv.dll。",
        svc_res.details,
    )


def launch_rdpwrap_tool(tool_name: str, install_dir: str = RDPWRAP_INSTALL_DIR) -> rdp.ActionResult:
    """启动 RDPCheck.exe 或 RDPConf.exe。"""
    if not rdp.is_windows():
        return rdp.ActionResult(False, f"当前非 Windows 系统，无法启动 {tool_name}。")
    exe_path = os.path.join(install_dir, tool_name)
    if not os.path.exists(exe_path):
        return rdp.ActionResult(False, f"未找到 {tool_name}，请先安装 RDP Wrapper。")
    try:
        subprocess.Popen([exe_path], cwd=install_dir)
        return rdp.ActionResult(True, f"已启动 {tool_name}。")
    except Exception as exc:
        return rdp.ActionResult(False, f"启动 {tool_name} 失败：{exc}")
