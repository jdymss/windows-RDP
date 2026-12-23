"""
Windows 远程桌面（RDP）检测与端口修改工具 - Tkinter 图形界面。
"""

from __future__ import annotations

import ctypes
import datetime
import os
import sys
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Callable, Optional

import rdp_manager as rdp
import rdpwrap_manager as rdpwrap
import version


def _enable_high_dpi() -> None:
    """在 Windows 高分屏下开启 DPI 感知，避免界面模糊。"""
    if not rdp.is_windows():
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _resolve_asset_path(rel_path: str) -> str:
    """解析资源文件路径，兼容源码运行与 PyInstaller 单文件打包。"""
    base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_dir, rel_path)


class RdpToolApp:
    """远程桌面检测与端口修改图形界面主类。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{version.APP_NAME} {version.APP_VERSION}")
        # 适配小分辨率屏幕与高 DPI 缩放
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        init_w = min(820, max(680, screen_w - 80))
        init_h = min(760, max(540, screen_h - 100))
        self.root.geometry(f"{init_w}x{init_h}")
        self.root.minsize(640, 480)
        self._apply_window_icon()

        self._busy = False
        self._log_visible = False
        self._current_status: Optional[rdp.RdpStatus] = None
        self._current_wrap_status: Optional[rdpwrap.RdpWrapStatus] = None

        self._setup_styles()
        self._build_ui()
        self.refresh_status()

    def _apply_window_icon(self) -> None:
        icon_path = _resolve_asset_path(os.path.join("assets", "app.ico"))
        if os.path.exists(icon_path):
            try:
                self.root.iconbitmap(icon_path)
            except Exception:
                pass

    def _setup_styles(self) -> None:
        style = ttk.Style()
        available = style.theme_names()
        if "vista" in available:
            style.theme_use("vista")
        elif "clam" in available:
            style.theme_use("clam")

        default_font = ("Microsoft YaHei UI", 10)
        self.root.option_add("*Font", default_font)

        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 14, "bold"))
        style.configure("SubTitle.TLabel", font=("Microsoft YaHei UI", 9), foreground="#555555")
        style.configure("StatusKey.TLabel", font=("Microsoft YaHei UI", 10), foreground="#333333")
        style.configure("StatusOk.TLabel", font=("Microsoft YaHei UI", 10, "bold"), foreground="#137333")
        style.configure("StatusWarn.TLabel", font=("Microsoft YaHei UI", 10, "bold"), foreground="#b06000")
        style.configure("StatusErr.TLabel", font=("Microsoft YaHei UI", 10, "bold"), foreground="#c5221f")
        style.configure("Primary.TButton", font=("Microsoft YaHei UI", 10, "bold"))

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=(12, 10, 12, 10))
        outer.pack(fill=tk.BOTH, expand=True)

        # 顶部标题与提权/刷新/关于按钮（始终固定在顶部）
        header = ttk.Frame(outer)
        header.pack(fill=tk.X, pady=(0, 8))

        title_box = ttk.Frame(header)
        title_box.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(title_box, text=version.APP_NAME, style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(
            title_box,
            text="一键检测远程桌面状态、开启/关闭服务、安全修改端口并自动配置防火墙放行",
            style="SubTitle.TLabel",
        ).pack(anchor=tk.W, pady=(2, 0))

        btn_box = ttk.Frame(header)
        btn_box.pack(side=tk.RIGHT)
        self.elevate_btn = ttk.Button(
            btn_box, text="以管理员身份重启", command=self._on_elevate
        )
        self.elevate_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.refresh_btn = ttk.Button(
            btn_box, text="刷新检测", command=self.refresh_status
        )
        self.refresh_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.toggle_log_btn = ttk.Button(
            btn_box, text="查看日志", command=self._toggle_log_panel
        )
        self.toggle_log_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.about_btn = ttk.Button(
            btn_box, text="关于", command=self._on_about
        )
        self.about_btn.pack(side=tk.LEFT)

        # 主容器：上方功能区可滚动，底部日志区默认隐藏，点击“查看日志”才显示
        self.content_wrap = ttk.Frame(outer)
        self.content_wrap.pack(fill=tk.BOTH, expand=True)

        top_wrap = ttk.Frame(self.content_wrap)
        top_wrap.pack(fill=tk.BOTH, expand=True)

        self.scroll_canvas = tk.Canvas(top_wrap, highlightthickness=0, borderwidth=0)
        top_scrollbar = ttk.Scrollbar(top_wrap, orient=tk.VERTICAL, command=self.scroll_canvas.yview)
        self.scroll_canvas.configure(yscrollcommand=top_scrollbar.set)

        top_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.scroll_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        main = ttk.Frame(self.scroll_canvas, padding=(0, 2, 6, 4))
        self._canvas_win_id = self.scroll_canvas.create_window((0, 0), window=main, anchor=tk.NW)

        main.bind(
            "<Configure>",
            lambda _e: self.scroll_canvas.configure(scrollregion=self.scroll_canvas.bbox("all")),
        )
        self.scroll_canvas.bind(
            "<Configure>",
            lambda e: self.scroll_canvas.itemconfigure(self._canvas_win_id, width=e.width),
        )
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)

        # 1. 状态总览卡片
        status_frame = ttk.LabelFrame(main, text=" 当前状态检测 ", padding=12)
        status_frame.pack(fill=tk.X, pady=(0, 10))

        for col in (1, 3):
            status_frame.columnconfigure(col, weight=1)

        self.lbl_admin = self._add_status_row(status_frame, 0, 0, "运行权限：")
        self.lbl_rdp = self._add_status_row(status_frame, 0, 2, "远程桌面开关：")
        self.lbl_service = self._add_status_row(status_frame, 1, 0, "TermService 服务：")
        self.lbl_port = self._add_status_row(status_frame, 1, 2, "当前 RDP 端口：")
        self.lbl_nla = self._add_status_row(status_frame, 2, 0, "NLA 身份验证：")
        self.lbl_fw = self._add_status_row(status_frame, 2, 2, "防火墙放行：")
        self.lbl_enc = self._add_status_row(status_frame, 3, 0, "加密与安全层：")
        self.lbl_domain = self._add_status_row(status_frame, 3, 2, "所属域/工作组：")

        addr_row = ttk.Frame(status_frame)
        addr_row.grid(row=4, column=0, columnspan=4, sticky=tk.EW, pady=(8, 0))
        ttk.Label(addr_row, text="本机连接地址：", style="StatusKey.TLabel").pack(side=tk.LEFT)
        self.conn_addr_var = tk.StringVar(value="检测中...")
        self.conn_entry = ttk.Entry(addr_row, textvariable=self.conn_addr_var, state="readonly")
        self.conn_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 8))
        ttk.Button(addr_row, text="复制地址", command=self._copy_address).pack(side=tk.LEFT)

        # 2. 远程桌面开关与服务控制
        ctrl_frame = ttk.LabelFrame(main, text=" 远程桌面与服务控制 ", padding=12)
        ctrl_frame.pack(fill=tk.X, pady=(0, 10))

        ctrl_row1 = ttk.Frame(ctrl_frame)
        ctrl_row1.pack(fill=tk.X)

        self.btn_enable_rdp = ttk.Button(
            ctrl_row1,
            text="开启远程桌面（强制关防火墙）",
            style="Primary.TButton",
            command=lambda: self._on_toggle_rdp(True, force_fw_off=True),
        )
        self.btn_enable_rdp.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_enable_rdp_fw_allow = ttk.Button(
            ctrl_row1,
            text="开启远程桌面（放行防火墙）",
            style="Primary.TButton",
            command=lambda: self._on_toggle_rdp(True, force_fw_off=False),
        )
        self.btn_enable_rdp_fw_allow.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_disable_rdp = ttk.Button(
            ctrl_row1,
            text="关闭远程桌面",
            command=lambda: self._on_toggle_rdp(False),
        )
        self.btn_disable_rdp.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_toggle_nla = ttk.Button(
            ctrl_row1,
            text="切换 NLA 验证",
            command=self._on_toggle_nla,
        )
        self.btn_toggle_nla.pack(side=tk.LEFT)

        ctrl_row2 = ttk.Frame(ctrl_frame)
        ctrl_row2.pack(fill=tk.X, pady=(8, 0))

        self.btn_start_req_svc = ttk.Button(
            ctrl_row2,
            text="启动必要远程服务",
            style="Primary.TButton",
            command=self._on_start_required_services,
        )
        self.btn_start_req_svc.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_restart_svc = ttk.Button(
            ctrl_row2,
            text="重启 RDP 服务",
            command=self._on_restart_service,
        )
        self.btn_restart_svc.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_force_fw_off = ttk.Button(
            ctrl_row2,
            text="强制关闭防火墙",
            command=self._on_force_disable_firewall,
        )
        self.btn_force_fw_off.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_gpupdate = ttk.Button(
            ctrl_row2,
            text="强制刷新策略",
            command=self._on_force_refresh_policy,
        )
        self.btn_gpupdate.pack(side=tk.LEFT)

        ctrl_row3 = ttk.Frame(ctrl_frame)
        ctrl_row3.pack(fill=tk.X, pady=(8, 0))

        self.btn_allow_any_enc = ttk.Button(
            ctrl_row3,
            text="允许任何加密方式连接（兼容模式）",
            style="Primary.TButton",
            command=lambda: self._on_set_encryption(True),
        )
        self.btn_allow_any_enc.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_safe_enc = ttk.Button(
            ctrl_row3,
            text="恢复推荐安全加密（NLA + 协商）",
            command=lambda: self._on_set_encryption(False),
        )
        self.btn_safe_enc.pack(side=tk.LEFT)

        ctrl_row4 = ttk.Frame(ctrl_frame)
        ctrl_row4.pack(fill=tk.X, pady=(6, 0))
        self.var_force_disable_fw = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            ctrl_row4,
            text="开启远程桌面时强制关闭 Windows 全部防火墙（域/专用/公用）",
            variable=self.var_force_disable_fw,
        ).pack(side=tk.LEFT)

        # 2.2 RDP Wrapper 多用户并发与家庭版支持（融合 stascorp/rdpwrap）
        wrap_frame = ttk.LabelFrame(
            main, text=" RDP Wrapper 多用户并发与家庭版支持（stascorp/rdpwrap） ", padding=12
        )
        wrap_frame.pack(fill=tk.X, pady=(0, 10))

        wrap_info_row = ttk.Frame(wrap_frame)
        wrap_info_row.pack(fill=tk.X, pady=(0, 8))
        for col in (1, 3):
            wrap_info_row.columnconfigure(col, weight=1)

        self.lbl_wrap_state = self._add_status_row(wrap_info_row, 0, 0, "RDPWrap 状态：")
        self.lbl_wrap_ver = self._add_status_row(wrap_info_row, 0, 2, "termsrv 版本适配：")
        self.lbl_wrap_multi = self._add_status_row(wrap_info_row, 1, 0, "并发会话模式：")

        wrap_btn_row = ttk.Frame(wrap_frame)
        wrap_btn_row.pack(fill=tk.X)

        self.btn_wrap_install = ttk.Button(
            wrap_btn_row,
            text="安装 / 修复 RDPWrap",
            style="Primary.TButton",
            command=self._on_wrap_install,
        )
        self.btn_wrap_install.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_update_ini = ttk.Button(
            wrap_btn_row,
            text="更新最新 rdpwrap.ini",
            command=self._on_wrap_update_ini,
        )
        self.btn_wrap_update_ini.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_auto_adapt = ttk.Button(
            wrap_btn_row,
            text="自动适配 TermService",
            style="Primary.TButton",
            command=self._on_wrap_auto_adapt,
        )
        self.btn_wrap_auto_adapt.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_toggle_multi = ttk.Button(
            wrap_btn_row,
            text="切换多用户并发",
            command=self._on_wrap_toggle_multi,
        )
        self.btn_wrap_toggle_multi.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_rdpcheck = ttk.Button(
            wrap_btn_row,
            text="RDPCheck 测试",
            command=self._on_wrap_rdpcheck,
        )
        self.btn_wrap_rdpcheck.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_rdpconf = ttk.Button(
            wrap_btn_row,
            text="RDPConf 诊断",
            command=self._on_wrap_rdpconf,
        )
        self.btn_wrap_rdpconf.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_wrap_uninstall = ttk.Button(
            wrap_btn_row,
            text="卸载还原",
            command=self._on_wrap_uninstall,
        )
        self.btn_wrap_uninstall.pack(side=tk.LEFT)

        # 2.5 网域用户加入远程桌面组
        group_frame = ttk.LabelFrame(main, text=" 远程桌面用户组（Remote Desktop Users）管理 ", padding=12)
        group_frame.pack(fill=tk.X, pady=(0, 10))

        group_input_row = ttk.Frame(group_frame)
        group_input_row.pack(fill=tk.X)

        ttk.Label(group_input_row, text="网域/本地账号：").pack(side=tk.LEFT)
        self.account_var = tk.StringVar()
        self.account_entry = ttk.Entry(group_input_row, textvariable=self.account_var, width=28)
        self.account_entry.pack(side=tk.LEFT, padx=(4, 8))

        self.btn_add_member = ttk.Button(
            group_input_row,
            text="加入远程组",
            style="Primary.TButton",
            command=self._on_add_group_member,
        )
        self.btn_add_member.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_remove_member = ttk.Button(
            group_input_row,
            text="移出选中成员",
            command=self._on_remove_group_member,
        )
        self.btn_remove_member.pack(side=tk.LEFT)

        ttk.Label(
            group_frame,
            text="支持格式：DOMAIN\\用户名、用户名@域名（UPN）、DOMAIN\\Domain Users 或本机用户名",
            style="SubTitle.TLabel",
        ).pack(anchor=tk.W, pady=(5, 4))

        list_box_wrap = ttk.Frame(group_frame)
        list_box_wrap.pack(fill=tk.X)

        self.member_listbox = tk.Listbox(list_box_wrap, height=4, font=("Consolas", 9))
        self.member_listbox.pack(side=tk.LEFT, fill=tk.X, expand=True)
        member_scroll = ttk.Scrollbar(list_box_wrap, orient=tk.VERTICAL, command=self.member_listbox.yview)
        member_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.member_listbox.configure(yscrollcommand=member_scroll.set)

        # 3. 端口修改区
        port_frame = ttk.LabelFrame(main, text=" 修改远程桌面端口 ", padding=12)
        port_frame.pack(fill=tk.X, pady=(0, 10))

        top_port_row = ttk.Frame(port_frame)
        top_port_row.pack(fill=tk.X)

        ttk.Label(top_port_row, text="新端口号（1024-65535）：").pack(side=tk.LEFT)
        self.port_var = tk.StringVar(value="3389")
        self.port_entry = ttk.Entry(top_port_row, textvariable=self.port_var, width=12)
        self.port_entry.pack(side=tk.LEFT, padx=(4, 10))

        self.btn_apply_port = ttk.Button(
            top_port_row,
            text="修改并应用端口",
            style="Primary.TButton",
            command=self._on_change_port,
        )
        self.btn_apply_port.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_restore_default = ttk.Button(
            top_port_row,
            text="恢复默认 3389",
            command=self._on_restore_default_port,
        )
        self.btn_restore_default.pack(side=tk.LEFT)

        opt_port_row = ttk.Frame(port_frame)
        opt_port_row.pack(fill=tk.X, pady=(8, 0))

        self.var_add_fw = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opt_port_row,
            text="自动添加 Windows 防火墙入站放行规则（强烈建议勾选）",
            variable=self.var_add_fw,
        ).pack(side=tk.LEFT, padx=(0, 16))

        self.var_restart_after_port = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opt_port_row,
            text="修改后立即重启 TermService 服务生效",
            variable=self.var_restart_after_port,
        ).pack(side=tk.LEFT)

        ttk.Label(
            port_frame,
            text="提示：若当前正在通过远程桌面连接本机，重启服务会导致连接短暂中断，请先确保云服务器安全组/路由器已放行新端口。",
            style="SubTitle.TLabel",
            wraplength=690,
        ).pack(anchor=tk.W, pady=(6, 0))

        # 3.5 连接测试与本机画面验证
        test_frame = ttk.LabelFrame(main, text=" 开启自检与本机远程连接画面测试 ", padding=12)
        test_frame.pack(fill=tk.X, pady=(0, 10))

        test_row = ttk.Frame(test_frame)
        test_row.pack(fill=tk.X)

        self.btn_test_readiness = ttk.Button(
            test_row,
            text="测试是否开启成功（RDP 握手自检）",
            style="Primary.TButton",
            command=self._on_test_readiness,
        )
        self.btn_test_readiness.pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(test_row, text="测试目标：").pack(side=tk.LEFT)
        self.test_host_var = tk.StringVar(value="127.0.0.2")
        self.test_host_combo = ttk.Combobox(
            test_row,
            textvariable=self.test_host_var,
            values=["127.0.0.2", "127.0.0.1"],
            width=18,
            state="readonly",
        )
        self.test_host_combo.pack(side=tk.LEFT, padx=(4, 8))

        self.btn_test_mstsc = ttk.Button(
            test_row,
            text="测试本机远程连接画面 (mstsc)",
            command=self._on_test_mstsc,
        )
        self.btn_test_mstsc.pack(side=tk.LEFT)

        ttk.Label(
            test_frame,
            text="说明：本机测试远程连接画面时建议使用 127.0.0.2（可绕过 mstsc 对 127.0.0.1 的同机回环限制）或本机局域网 IP。",
            style="SubTitle.TLabel",
            wraplength=710,
        ).pack(anchor=tk.W, pady=(6, 0))

        # 4. 操作日志区（默认隐藏，点击顶部“查看日志”按钮才显示）
        self.log_frame = ttk.LabelFrame(self.content_wrap, text=" 检测与操作日志 ", padding=8)

        self.log_text = scrolledtext.ScrolledText(
            self.log_frame,
            height=8,
            state=tk.DISABLED,
            wrap=tk.WORD,
            font=("Consolas", 9),
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

    def _toggle_log_panel(self) -> None:
        if self._log_visible:
            self.log_frame.pack_forget()
            self._log_visible = False
            self.toggle_log_btn.configure(text="查看日志")
        else:
            self.log_frame.pack(fill=tk.BOTH, expand=False, pady=(8, 0))
            self._log_visible = True
            self.toggle_log_btn.configure(text="隐藏日志")
            self.log_text.see(tk.END)

    def _on_mousewheel(self, event: tk.Event) -> None:
        """在鼠标位于上半部分功能区时支持滚轮上下滚动。"""
        widget = event.widget
        if widget in (self.log_text, self.member_listbox):
            return
        if hasattr(self, "scroll_canvas") and event.delta:
            self.scroll_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    @staticmethod
    def _add_status_row(parent: ttk.Frame, row: int, col: int, key_text: str) -> ttk.Label:
        ttk.Label(parent, text=key_text, style="StatusKey.TLabel").grid(
            row=row, column=col, sticky=tk.W, padx=(0, 4), pady=3
        )
        val_label = ttk.Label(parent, text="检测中...", style="StatusWarn.TLabel")
        val_label.grid(row=row, column=col + 1, sticky=tk.W, padx=(0, 16), pady=3)
        return val_label

    def append_log(self, message: str) -> None:
        now = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{now}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for widget in (
            self.refresh_btn,
            self.elevate_btn,
            self.btn_enable_rdp,
            self.btn_enable_rdp_fw_allow,
            self.btn_disable_rdp,
            self.btn_toggle_nla,
            self.btn_start_req_svc,
            self.btn_restart_svc,
            self.btn_allow_any_enc,
            self.btn_safe_enc,
            self.btn_force_fw_off,
            self.btn_gpupdate,
            self.btn_wrap_install,
            self.btn_wrap_update_ini,
            self.btn_wrap_auto_adapt,
            self.btn_wrap_toggle_multi,
            self.btn_wrap_rdpcheck,
            self.btn_wrap_rdpconf,
            self.btn_wrap_uninstall,
            self.btn_add_member,
            self.btn_remove_member,
            self.account_entry,
            self.btn_apply_port,
            self.btn_restore_default,
            self.port_entry,
            self.btn_test_readiness,
            self.btn_test_mstsc,
        ):
            widget.configure(state=state)

    def _run_async(self, worker: Callable[[], object], on_done: Callable[[object], None]) -> None:
        if self._busy:
            return
        self._set_busy(True)

        def _target() -> None:
            try:
                result = worker()
            except Exception as exc:  # noqa: BLE001
                result = rdp.ActionResult(False, f"执行过程中出现未预期异常：{exc}")
            self.root.after(0, lambda: self._finish_async(result, on_done))

        threading.Thread(target=_target, daemon=True).start()

    def _finish_async(self, result: object, on_done: Callable[[object], None]) -> None:
        self._set_busy(False)
        on_done(result)

    def refresh_status(self) -> None:
        self.append_log("正在检测远程桌面与 RDP Wrapper 状态...")
        self._run_async(
            lambda: (rdp.detect_rdp_status(), rdpwrap.detect_rdpwrap_status()),
            self._apply_status,
        )

    def _apply_status(self, status_pair: object) -> None:
        if not isinstance(status_pair, tuple) or len(status_pair) != 2:
            return
        status_obj, wrap_obj = status_pair
        if not isinstance(status_obj, rdp.RdpStatus) or not isinstance(wrap_obj, rdpwrap.RdpWrapStatus):
            return
        st = status_obj
        wt = wrap_obj
        self._current_status = st
        self._current_wrap_status = wt

        if not st.is_windows:
            self.lbl_admin.configure(text="非 Windows 环境", style="StatusWarn.TLabel")
            self.lbl_rdp.configure(text="不支持检测", style="StatusWarn.TLabel")
            self.lbl_service.configure(text="不支持检测", style="StatusWarn.TLabel")
            self.lbl_port.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_nla.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_fw.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_enc.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_domain.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_wrap_state.configure(text="不支持检测", style="StatusWarn.TLabel")
            self.lbl_wrap_ver.configure(text="未知", style="StatusWarn.TLabel")
            self.lbl_wrap_multi.configure(text="未知", style="StatusWarn.TLabel")
            self.member_listbox.delete(0, tk.END)
            self.conn_addr_var.set("请在 Windows 环境下运行本工具")
            self.append_log(st.error_message)
            return

        # 权限
        if st.is_admin:
            self.lbl_admin.configure(text="管理员（可执行修改）", style="StatusOk.TLabel")
            self.elevate_btn.configure(state=tk.DISABLED)
        else:
            self.lbl_admin.configure(text="普通用户（仅只读检测）", style="StatusErr.TLabel")
            self.elevate_btn.configure(state=tk.NORMAL)

        # RDP 开关
        if st.policy_rdp_denied is True:
            self.lbl_rdp.configure(text="被组策略禁用 (Policies=1)", style="StatusErr.TLabel")
        elif st.rdp_enabled is True:
            self.lbl_rdp.configure(text="已开启", style="StatusOk.TLabel")
        elif st.rdp_enabled is False:
            self.lbl_rdp.configure(text="已关闭", style="StatusErr.TLabel")
        else:
            self.lbl_rdp.configure(text="读取失败", style="StatusWarn.TLabel")

        # 服务（包含 CryptSvc / KeyIso / TermService / SessionEnv / UmRdpService）
        stopped_rel = [k for k, v in st.related_services.items() if v != "RUNNING"]
        if st.service_state == "RUNNING" and not stopped_rel:
            svc_text = f"必要服务全部运行（{st.service_start_type}）"
            svc_style = "StatusOk.TLabel"
        elif st.service_state == "RUNNING" and stopped_rel:
            svc_text = f"缺少服务（{','.join(stopped_rel)}）"
            svc_style = "StatusWarn.TLabel"
        else:
            svc_text = f"{st.service_state}（未运行：{','.join(stopped_rel) or 'TermService'}）"
            svc_style = "StatusErr.TLabel"
        self.lbl_service.configure(text=svc_text, style=svc_style)

        # 端口
        if st.port is not None:
            listen_text = "监听中" if st.port_listening else "未监听"
            port_style = "StatusOk.TLabel" if st.port_listening else "StatusWarn.TLabel"
            self.lbl_port.configure(text=f"{st.port}（{listen_text}）", style=port_style)
            self.port_var.set(str(st.port))
        else:
            self.lbl_port.configure(text="读取失败", style="StatusErr.TLabel")

        # NLA
        if st.nla_enabled is True:
            self.lbl_nla.configure(text="已开启（推荐）", style="StatusOk.TLabel")
        elif st.nla_enabled is False:
            self.lbl_nla.configure(text="已关闭", style="StatusWarn.TLabel")
        else:
            self.lbl_nla.configure(text="读取失败", style="StatusWarn.TLabel")

        # 防火墙
        if st.firewall_enabled is False:
            self.lbl_fw.configure(text="防火墙已关闭（不拦截）", style="StatusOk.TLabel")
        elif st.firewall_allowed is True:
            self.lbl_fw.configure(text="已开启且已放行", style="StatusOk.TLabel")
        elif st.firewall_allowed is False:
            self.lbl_fw.configure(text="已开启但未放行", style="StatusErr.TLabel")
        else:
            self.lbl_fw.configure(text="未知", style="StatusWarn.TLabel")

        # 加密与安全层
        if st.nla_enabled is False and st.security_layer == 0 and st.min_encryption_level == 0:
            self.lbl_enc.configure(text="允许任何加密方式（兼容）", style="StatusOk.TLabel")
        elif st.security_layer is not None or st.min_encryption_level is not None:
            self.lbl_enc.configure(
                text=f"安全层={st.security_layer}，最低加密={st.min_encryption_level}",
                style="StatusWarn.TLabel",
            )
        else:
            self.lbl_enc.configure(text="读取失败", style="StatusWarn.TLabel")

        # 域/工作组
        if st.is_domain_joined:
            self.lbl_domain.configure(text=f"已加域（{st.domain_name}）", style="StatusOk.TLabel")
            if not self.account_var.get().strip():
                short_dom = st.domain_name.split(".")[0].upper()
                self.account_var.set(f"{short_dom}\\")
        else:
            self.lbl_domain.configure(text=f"工作组（{st.domain_name}）", style="StatusWarn.TLabel")

        # 远程桌面组成员
        self.member_listbox.delete(0, tk.END)
        for member in st.rdp_group_members:
            self.member_listbox.insert(tk.END, member)

        # RDP Wrapper 状态
        if wt.using_rdpwrap and wt.installed:
            self.lbl_wrap_state.configure(text="已安装并接管 (rdpwrap.dll)", style="StatusOk.TLabel")
        elif wt.installed:
            self.lbl_wrap_state.configure(text="已下载但未接管", style="StatusWarn.TLabel")
        else:
            self.lbl_wrap_state.configure(text="未安装（原生 termsrv）", style="StatusWarn.TLabel")

        if wt.termsrv_version:
            if wt.ini_supported is True and not wt.ini_auto_adapted:
                self.lbl_wrap_ver.configure(text=f"{wt.termsrv_version}（官方已适配）", style="StatusOk.TLabel")
            elif wt.ini_supported is True and wt.ini_auto_adapted:
                self.lbl_wrap_ver.configure(
                    text=f"{wt.termsrv_version}（自动适配·未监听请还原）",
                    style="StatusWarn.TLabel",
                )
            elif wt.ini_supported is False:
                self.lbl_wrap_ver.configure(text=f"{wt.termsrv_version}（未适配，请更新 ini）", style="StatusErr.TLabel")
            else:
                self.lbl_wrap_ver.configure(text=f"{wt.termsrv_version}（未安装 ini）", style="StatusWarn.TLabel")
        else:
            self.lbl_wrap_ver.configure(text="读取失败", style="StatusWarn.TLabel")

        if wt.single_session_per_user is False:
            self.lbl_wrap_multi.configure(text="多用户并发（已开启）", style="StatusOk.TLabel")
        elif wt.single_session_per_user is True:
            self.lbl_wrap_multi.configure(text="单会话限制", style="StatusWarn.TLabel")
        else:
            self.lbl_wrap_multi.configure(text="默认", style="StatusWarn.TLabel")

        # 连接地址
        port_num = st.port or rdp.DEFAULT_RDP_PORT
        if st.local_ips:
            formatted = "  |  ".join(f"{ip}:{port_num}" for ip in st.local_ips)
            self.conn_addr_var.set(formatted)
            host_choices = ["127.0.0.2", *st.local_ips, "127.0.0.1"]
        else:
            self.conn_addr_var.set(f"127.0.0.1:{port_num}")
            host_choices = ["127.0.0.2", "127.0.0.1"]
        self.test_host_combo.configure(values=host_choices)
        if self.test_host_var.get() not in host_choices:
            self.test_host_var.set("127.0.0.2")

        self.append_log(
            f"检测完成：RDP={'开启' if st.rdp_enabled else '关闭'}，"
            f"服务={st.service_state}，端口={st.port}（{'监听中' if st.port_listening else '未监听'}）。"
        )

    def _check_admin_before_write(self) -> bool:
        if not rdp.is_windows():
            messagebox.showwarning("环境提示", "当前为非 Windows 系统，无法修改 Windows 远程桌面配置。")
            return False
        if not rdp.is_admin():
            if messagebox.askyesno(
                "需要管理员权限",
                "修改远程桌面设置、端口与防火墙规则需要管理员权限。\n是否立即以管理员身份重启本工具？",
            ):
                self._on_elevate()
            return False
        return True

    def _on_elevate(self) -> None:
        res = rdp.relaunch_as_admin()
        self.append_log(res.message)
        if res.success:
            self.root.destroy()
        else:
            messagebox.showerror("提权失败", res.message)

    def _copy_address(self) -> None:
        text = self.conn_addr_var.get().strip()
        if not text:
            return
        first_addr = text.split("|")[0].strip()
        self.root.clipboard_clear()
        self.root.clipboard_append(first_addr)
        self.append_log(f"已复制连接地址到剪贴板：{first_addr}")

    def _handle_action_result(self, res: object) -> None:
        if not isinstance(res, rdp.ActionResult):
            return
        self.append_log(res.message)
        if res.details:
            for line in res.details.splitlines():
                self.append_log(f"  {line}")
        if res.success:
            messagebox.showinfo("操作成功", res.message)
        else:
            messagebox.showerror("操作失败", res.message)
        self.refresh_status()

    def _on_toggle_rdp(self, enabled: bool, force_fw_off: Optional[bool] = None) -> None:
        if not self._check_admin_before_write():
            return
        if not enabled and not messagebox.askyesno("确认操作", "确定要关闭远程桌面吗？关闭后将无法通过 RDP 远程连接本机。"):
            return
        use_force_fw_off = self.var_force_disable_fw.get() if force_fw_off is None else force_fw_off
        if enabled:
            action_name = "开启远程桌面（强制关防火墙）" if use_force_fw_off else "开启远程桌面（放行防火墙）"
        else:
            action_name = "关闭远程桌面"
        self.append_log(f"正在执行：{action_name}...")
        self._run_async(
            lambda: rdp.set_rdp_enabled(
                enabled,
                ensure_firewall=True,
                force_disable_firewall=use_force_fw_off,
            ),
            self._handle_action_result,
        )

    def _on_force_disable_firewall(self) -> None:
        if not self._check_admin_before_write():
            return
        if not messagebox.askyesno(
            "确认强制关闭防火墙",
            "确定要强制关闭 Windows 全部配置文件（域/专用/公用）防火墙吗？",
        ):
            return
        self.append_log("正在强制关闭 Windows 防火墙...")
        self._run_async(rdp.disable_all_firewalls, self._handle_action_result)

    def _on_force_refresh_policy(self) -> None:
        if not rdp.is_windows():
            messagebox.showwarning("环境提示", "当前为非 Windows 系统，无法执行 gpupdate 刷新策略。")
            return
        self.append_log("正在执行 gpupdate /force 强制刷新组策略...")
        self._run_async(rdp.force_refresh_group_policy, self._handle_action_result)

    def _on_wrap_install(self) -> None:
        if not self._check_admin_before_write():
            return
        if not messagebox.askyesno(
            "确认安装 RDP Wrapper",
            "将从官方仓库下载 RDPWrap-v1.6.2 并安装至 C:\\Program Files\\RDP Wrapper，\n"
            "同时更新最新 rdpwrap.ini 并开启多用户并发支持，是否继续？",
        ):
            return
        self.append_log("正在安装并配置 RDP Wrapper...")
        self._run_async(
            lambda: rdpwrap.install_rdpwrap(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_wrap_update_ini(self) -> None:
        if not self._check_admin_before_write():
            return
        self.append_log("正在在线更新最新 rdpwrap.ini...")
        self._run_async(
            lambda: rdpwrap.update_rdpwrap_ini(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_wrap_auto_adapt(self) -> None:
        if not self._check_admin_before_write():
            return
        self.append_log("正在自动适配当前系统 TermService 版本...")
        self._run_async(
            lambda: rdpwrap.auto_adapt_termsrv_version(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_wrap_toggle_multi(self) -> None:
        if not self._check_admin_before_write():
            return
        allow_multi = True
        if self._current_wrap_status and self._current_wrap_status.single_session_per_user is False:
            allow_multi = False
        self.append_log(f"正在切换会话模式为：{'多用户并发' if allow_multi else '单用户会话'}...")
        self._run_async(lambda: rdpwrap.set_multi_session_enabled(allow_multi), self._handle_action_result)

    def _on_wrap_rdpcheck(self) -> None:
        res = rdpwrap.launch_rdpwrap_tool("RDPCheck.exe")
        self.append_log(res.message)
        if not res.success:
            messagebox.showwarning("提示", res.message)

    def _on_wrap_rdpconf(self) -> None:
        res = rdpwrap.launch_rdpwrap_tool("RDPConf.exe")
        self.append_log(res.message)
        if not res.success:
            messagebox.showwarning("提示", res.message)

    def _on_wrap_uninstall(self) -> None:
        if not self._check_admin_before_write():
            return
        if not messagebox.askyesno(
            "确认卸载 RDP Wrapper",
            "确定卸载 RDP Wrapper 并恢复系统原生 termsrv.dll 吗？",
        ):
            return
        self.append_log("正在卸载 RDP Wrapper 并还原原生服务...")
        self._run_async(
            lambda: rdpwrap.uninstall_rdpwrap(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_toggle_nla(self) -> None:
        if not self._check_admin_before_write():
            return
        target = True if (self._current_status and self._current_status.nla_enabled is False) else False
        action_name = "开启 NLA 身份验证" if target else "关闭 NLA 身份验证"
        self.append_log(f"正在执行：{action_name}...")
        self._run_async(lambda: rdp.set_nla_enabled(target), self._handle_action_result)

    def _on_set_encryption(self, allow_any: bool) -> None:
        if not self._check_admin_before_write():
            return
        action_name = "允许任何加密方式连接（兼容模式）" if allow_any else "恢复推荐安全加密模式"
        self.append_log(f"正在执行：{action_name}...")
        self._run_async(lambda: rdp.set_allow_any_encryption(allow_any), self._handle_action_result)

    def _on_add_group_member(self) -> None:
        if not self._check_admin_before_write():
            return
        account = self.account_var.get()
        ok, cleaned, err = rdp.validate_account_name(account)
        if not ok:
            messagebox.showwarning("账号格式提示", err)
            return
        self.append_log(f"正在将 {cleaned} 加入远程桌面组...")
        self._run_async(lambda: rdp.add_user_to_rdp_group(cleaned), self._handle_action_result)

    def _on_remove_group_member(self) -> None:
        if not self._check_admin_before_write():
            return
        sel = self.member_listbox.curselection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择要移出的成员。")
            return
        member = str(self.member_listbox.get(sel[0]))
        if not messagebox.askyesno("确认移除", f"确定将 {member} 从远程桌面组移除吗？"):
            return
        self.append_log(f"正在将 {member} 从远程桌面组移除...")
        self._run_async(lambda: rdp.remove_user_from_rdp_group(member), self._handle_action_result)

    def _on_start_required_services(self) -> None:
        if not self._check_admin_before_write():
            return
        self.append_log("正在解除禁用并启动全部必要远程服务...")
        self._run_async(
            lambda: rdp.start_required_rdp_services(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_restart_service(self) -> None:
        if not self._check_admin_before_write():
            return
        if not messagebox.askyesno(
            "确认重启服务",
            "重启 TermService 服务会使当前远程桌面连接短暂断开，是否继续？",
        ):
            return
        self.append_log("正在重启 TermService 服务...")
        self._run_async(
            lambda: rdp.restart_termservice(
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg))
            ),
            self._handle_action_result,
        )

    def _on_change_port(self) -> None:
        if not self._check_admin_before_write():
            return
        ok, port, warn = rdp.validate_port(self.port_var.get())
        if not ok or port is None:
            messagebox.showwarning("端口格式错误", warn)
            return

        confirm_msg = f"确定将远程桌面端口修改为 {port} 吗？"
        if warn:
            confirm_msg += f"\n\n{warn}"
        if self.var_restart_after_port.get():
            confirm_msg += "\n\n修改后将立即重启 TermService 服务，当前 RDP 会话会短暂断开。"

        if not messagebox.askyesno("确认修改端口", confirm_msg):
            return

        add_fw = self.var_add_fw.get()
        restart_svc = self.var_restart_after_port.get()
        self.append_log(f"正在修改远程桌面端口为 {port}...")
        self._run_async(
            lambda: rdp.change_rdp_port(
                new_port=port,
                add_firewall=add_fw,
                restart_service=restart_svc,
                log_cb=lambda m: self.root.after(0, lambda msg=m: self.append_log(msg)),
            ),
            self._handle_action_result,
        )

    def _on_restore_default_port(self) -> None:
        self.port_var.set(str(rdp.DEFAULT_RDP_PORT))
        self._on_change_port()

    def _on_test_readiness(self) -> None:
        self.append_log("正在执行远程桌面开启状态与 RDP 协议握手自检...")
        self._run_async(rdp.test_rdp_readiness, self._handle_action_result)

    def _on_test_mstsc(self) -> None:
        if not rdp.is_windows():
            messagebox.showwarning("环境提示", "当前为非 Windows 系统，无法启动 mstsc.exe 测试连接画面。")
            return
        host = self.test_host_var.get().strip() or "127.0.0.2"
        port = self._current_status.port if (self._current_status and self._current_status.port) else None
        res = rdp.launch_mstsc_test(target_host=host, port=port)
        self.append_log(res.message)
        if res.details:
            self.append_log(f"  {res.details}")
        if not res.success:
            messagebox.showerror("启动失败", res.message)

    def _on_about(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("关于本软件")
        win.geometry("460x225")
        win.resizable(False, False)
        win.transient(self.root)
        win.grab_set()

        icon_path = _resolve_asset_path(os.path.join("assets", "app.ico"))
        if os.path.exists(icon_path):
            try:
                win.iconbitmap(icon_path)
            except Exception:
                pass

        frame = ttk.Frame(win, padding=18)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text=version.APP_NAME, style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(
            frame,
            text=f"当前版本：{version.APP_VERSION}",
            style="StatusOk.TLabel",
        ).pack(anchor=tk.W, pady=(6, 8))

        info_text = (
            f"开源协议：{version.APP_LICENSE}\n"
            "核心功能：Windows 远程桌面检测、端口修改、防火墙识别、\n"
            "兼容加密模式、网域用户加入远程组、RDP 握手自检与画面测试。"
        )
        ttk.Label(frame, text=info_text, justify=tk.LEFT).pack(anchor=tk.W, pady=(0, 14))

        ttk.Button(frame, text="关闭", command=win.destroy).pack(anchor=tk.E)


def main() -> None:
    _enable_high_dpi()
    root = tk.Tk()
    RdpToolApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
