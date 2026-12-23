"""rdp_manager 模块单元测试（在非 Windows 环境下通过 Mock 验证核心逻辑）。"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import rdp_manager as rdp
import rdpwrap_manager as rdpwrap
import version


class TestPortValidation(unittest.TestCase):
    """端口合法性校验测试。"""

    def test_valid_ports(self) -> None:
        ok, port, warn = rdp.validate_port("3389")
        self.assertTrue(ok)
        self.assertEqual(port, 3389)
        self.assertEqual(warn, "")

        ok, port, warn = rdp.validate_port(" 33890 ")
        self.assertTrue(ok)
        self.assertEqual(port, 33890)
        self.assertEqual(warn, "")

    def test_reserved_port_warning(self) -> None:
        ok, port, warn = rdp.validate_port("3306")
        self.assertTrue(ok)
        self.assertEqual(port, 3306)
        self.assertIn("3306", warn)

    def test_invalid_ports(self) -> None:
        for bad in ("abc", "", "0", "80", "1023", "65536", "-1"):
            ok, port, msg = rdp.validate_port(bad)
            self.assertFalse(ok, f"端口 {bad!r} 应校验失败")
            self.assertIsNone(port)
            self.assertTrue(len(msg) > 0)


class TestScOutputParsers(unittest.TestCase):
    """Windows sc 命令输出解析测试。"""

    def test_parse_sc_query_output(self) -> None:
        sample = (
            "SERVICE_NAME: TermService\n"
            "        TYPE               : 30  WIN32\n"
            "        STATE              : 4  RUNNING\n"
        )
        self.assertEqual(rdp.parse_sc_query_output(sample), "RUNNING")
        self.assertEqual(rdp.parse_sc_query_output("invalid"), "UNKNOWN")

    def test_parse_sc_qc_output(self) -> None:
        sample_auto = "        START_TYPE         : 2   AUTO_START\n"
        sample_demand = "        START_TYPE         : 3   DEMAND_START\n"
        sample_disabled = "        START_TYPE         : 4   DISABLED\n"
        self.assertEqual(rdp.parse_sc_qc_output(sample_auto), "AUTO")
        self.assertEqual(rdp.parse_sc_qc_output(sample_demand), "DEMAND")
        self.assertEqual(rdp.parse_sc_qc_output(sample_disabled), "DISABLED")


class TestRdpOperationsMocked(unittest.TestCase):
    """模拟 Windows 环境测试开启 RDP 与修改端口流程。"""

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._read_reg_dword")
    @patch("rdp_manager.is_port_listening", return_value=True)
    @patch("rdp_manager.get_termservice_status", return_value=("RUNNING", "AUTO"))
    @patch("rdp_manager.get_service_status", return_value=("RUNNING", "AUTO"))
    @patch("rdp_manager.is_firewall_enabled", return_value=True)
    @patch("rdp_manager.check_firewall_port_allowed", return_value=True)
    @patch("rdp_manager.get_domain_info", return_value=(True, "CORP.LOCAL"))
    @patch("rdp_manager.get_rdp_group_members", return_value=["CORP\\zhangsan"])
    @patch("rdp_manager.get_local_ipv4_addresses", return_value=["192.168.1.100"])
    def test_detect_rdp_status_windows(
        self,
        _mock_ips,
        _mock_members,
        _mock_domain,
        _mock_fw,
        _mock_fw_enabled,
        _mock_rel_svc,
        _mock_svc,
        _mock_listen,
        mock_reg,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_reg.side_effect = [0, None, 1, 0, 1, 33890]
        st = rdp.detect_rdp_status()
        self.assertTrue(st.is_windows)
        self.assertTrue(st.is_admin)
        self.assertTrue(st.rdp_enabled)
        self.assertTrue(st.nla_enabled)
        self.assertEqual(st.security_layer, 0)
        self.assertEqual(st.min_encryption_level, 1)
        self.assertEqual(st.port, 33890)
        self.assertTrue(st.port_listening)
        self.assertEqual(st.service_state, "RUNNING")
        self.assertTrue(st.firewall_enabled)
        self.assertTrue(st.firewall_allowed)
        self.assertTrue(st.is_domain_joined)
        self.assertEqual(st.domain_name, "CORP.LOCAL")
        self.assertEqual(st.rdp_group_members, ["CORP\\zhangsan"])
        self.assertEqual(st.local_ips, ["192.168.1.100"])

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._read_reg_dword", return_value=3389)
    @patch("rdp_manager.is_port_excluded_by_windows", return_value=False)
    @patch("rdp_manager.is_port_in_use", return_value=False)
    @patch("rdp_manager._write_reg_dword")
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.get_termservice_status", return_value=("RUNNING", "AUTO"))
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["All running"]))
    @patch("rdp_manager.is_firewall_enabled", return_value=True)
    @patch("rdp_manager.time.sleep", return_value=None)
    def test_change_rdp_port_success(
        self,
        _mock_sleep,
        _mock_fw_enabled,
        _mock_ensure_svc,
        _mock_svc,
        mock_cmd,
        mock_write,
        _mock_in_use,
        _mock_excl,
        _mock_read,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="OK", stderr="")
        res = rdp.change_rdp_port(33999, add_firewall=True, restart_service=True)
        self.assertTrue(res.success, res.message)
        mock_write.assert_called_once_with(rdp.RDP_TCP_REG_PATH, "PortNumber", 33999)
        self.assertIn("33999", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._read_reg_dword", return_value=3389)
    @patch("rdp_manager.is_port_excluded_by_windows", return_value=False)
    @patch("rdp_manager.is_port_in_use", return_value=True)
    def test_change_rdp_port_in_use(
        self,
        _mock_in_use,
        _mock_excl,
        _mock_read,
        _mock_admin,
        _mock_win,
    ) -> None:
        res = rdp.change_rdp_port(33999)
        self.assertFalse(res.success)
        self.assertIn("占用", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=False)
    def test_require_admin_for_write(self, _mock_admin, _mock_win) -> None:
        res = rdp.set_rdp_enabled(True)
        self.assertFalse(res.success)
        self.assertIn("管理员", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._write_reg_dword")
    @patch("rdp_manager._read_reg_dword", side_effect=[None, 1, 0, 6535])
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["TermService OK", "SessionEnv OK", "UmRdpService OK"]))
    @patch("rdp_manager.is_port_listening", side_effect=[False, True])
    @patch("rdp_manager.restart_termservice", return_value=rdp.ActionResult(True, "OK"))
    @patch("rdp_manager.disable_all_firewalls", return_value=rdp.ActionResult(True, "FW OFF OK"))
    def test_enable_rdp_restarts_service_when_not_listening(
        self,
        mock_fw_off,
        mock_restart,
        _mock_listen,
        _mock_ensure,
        mock_cmd,
        _mock_read,
        _mock_write,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        res = rdp.set_rdp_enabled(True)
        self.assertTrue(res.success)
        mock_restart.assert_called_once()
        mock_fw_off.assert_called_once()
        self.assertIn("已重启 TermService", res.details)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._write_reg_dword")
    @patch("rdp_manager._read_reg_dword", side_effect=[None, 1, 0, 33890])
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["All OK"]))
    @patch("rdp_manager.is_port_listening", return_value=True)
    @patch("rdp_manager.ensure_firewall_rule", return_value=rdp.ActionResult(True, "防火墙已放行端口 33890"))
    @patch("rdp_manager.disable_all_firewalls")
    def test_enable_rdp_allow_firewall_without_disabling(
        self,
        mock_fw_off,
        mock_fw_allow,
        _mock_listen,
        _mock_ensure,
        _mock_read,
        _mock_write,
        _mock_admin,
        _mock_win,
    ) -> None:
        res = rdp.set_rdp_enabled(True, ensure_firewall=True, force_disable_firewall=False)
        self.assertTrue(res.success)
        mock_fw_off.assert_not_called()
        mock_fw_allow.assert_called_once_with(33890)


class TestEncryptionAndDomainGroup(unittest.TestCase):
    """允许任何加密方式连接与网域用户加入远程组测试。"""

    def test_validate_account_name(self) -> None:
        for good in ("CORP\\zhangsan", "zhangsan@corp.com", "CORP\\Domain Users", "admin"):
            ok, cleaned, err = rdp.validate_account_name(good)
            self.assertTrue(ok, f"{good} 应合法: {err}")
            self.assertEqual(cleaned, good)

        for bad in ("", "   ", "user;whoami", "user&calc", "user' OR '1'='1"):
            ok, _, err = rdp.validate_account_name(bad)
            self.assertFalse(ok, f"{bad!r} 应被拦截")
            self.assertTrue(len(err) > 0)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._write_reg_dword")
    def test_set_allow_any_encryption(self, mock_write, _mock_admin, _mock_win) -> None:
        res = rdp.set_allow_any_encryption(True)
        self.assertTrue(res.success)
        self.assertEqual(mock_write.call_count, 3)
        mock_write.assert_any_call(rdp.RDP_TCP_REG_PATH, "UserAuthentication", 0)
        mock_write.assert_any_call(rdp.RDP_TCP_REG_PATH, "SecurityLayer", 0)
        mock_write.assert_any_call(rdp.RDP_TCP_REG_PATH, "MinEncryptionLevel", 0)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["[正常] TermService -> RUNNING"]))
    def test_start_required_rdp_services(self, _mock_ensure, _mock_admin, _mock_win) -> None:
        res = rdp.start_required_rdp_services()
        self.assertTrue(res.success)
        self.assertIn("已启动", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_add_and_remove_domain_user(self, mock_cmd, _mock_admin, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        res_add = rdp.add_user_to_rdp_group("CORP\\zhangsan")
        self.assertTrue(res_add.success)
        self.assertIn("CORP\\zhangsan", res_add.message)

        res_rm = rdp.remove_user_from_rdp_group("CORP\\zhangsan")
        self.assertTrue(res_rm.success)
        self.assertIn("移除", res_rm.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_get_rdp_group_members(self, mock_cmd, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="CORP\\zhangsan\nCORP\\Domain Users\n",
            stderr="",
        )
        members = rdp.get_rdp_group_members()
        self.assertEqual(members, ["CORP\\zhangsan", "CORP\\Domain Users"])


class TestRdpSelfTestAndMstsc(unittest.TestCase):
    """RDP 握手探测、开启自检与本机 mstsc 连接画面测试。"""

    def test_probe_rdp_handshake_success(self) -> None:
        # 构造标准 TPKT + X.224 CC (0xd0) + RDP_NEG_RSP (type=0x02, proto=0x00000000 标准 RDP)
        fake_cc = bytes.fromhex("030000130ed000001234000200080000000000")
        with patch("rdp_manager.socket.socket") as mock_sock_cls:
            sock_inst = mock_sock_cls.return_value.__enter__.return_value
            sock_inst.recv.return_value = fake_cc
            ok, msg = rdp.probe_rdp_handshake("127.0.0.1", 33890)
            self.assertTrue(ok, msg)
            self.assertIn("握手成功", msg)

    def test_probe_rdp_handshake_invalid_protocol(self) -> None:
        with patch("rdp_manager.socket.socket") as mock_sock_cls:
            sock_inst = mock_sock_cls.return_value.__enter__.return_value
            sock_inst.recv.return_value = b"HTTP/1.1 200 OK\r\n"
            ok, msg = rdp.probe_rdp_handshake("127.0.0.1", 8080)
            self.assertFalse(ok)
            self.assertIn("不符合 RDP", msg)

    @patch("rdp_manager.detect_rdp_status")
    @patch("rdp_manager.probe_rdp_handshake", return_value=(True, "RDP 协议握手成功。"))
    def test_rdp_readiness_all_pass(self, _mock_probe, mock_status) -> None:
        mock_status.return_value = rdp.RdpStatus(
            is_windows=True,
            is_admin=True,
            rdp_enabled=True,
            nla_enabled=False,
            security_layer=0,
            min_encryption_level=1,
            port=33890,
            port_listening=True,
            service_state="RUNNING",
            service_start_type="AUTO",
            related_services={"TermService": "RUNNING", "SessionEnv": "RUNNING", "UmRdpService": "RUNNING"},
            policy_rdp_denied=False,
            firewall_enabled=True,
            firewall_allowed=True,
            is_domain_joined=False,
            domain_name="WORKGROUP",
            rdp_group_members=[],
            local_ips=["192.168.1.100"],
        )
        res = rdp.test_rdp_readiness()
        self.assertTrue(res.success, res.details)
        self.assertIn("自检通过", res.message)

    @patch("rdp_manager.detect_rdp_status")
    @patch("rdp_manager.probe_rdp_handshake", return_value=(True, "RDP 协议握手成功。"))
    def test_rdp_readiness_firewall_disabled(self, _mock_probe, mock_status) -> None:
        mock_status.return_value = rdp.RdpStatus(
            is_windows=True,
            is_admin=True,
            rdp_enabled=True,
            nla_enabled=False,
            security_layer=0,
            min_encryption_level=1,
            port=3389,
            port_listening=True,
            service_state="RUNNING",
            service_start_type="AUTO",
            related_services={"TermService": "RUNNING", "SessionEnv": "RUNNING", "UmRdpService": "RUNNING"},
            policy_rdp_denied=False,
            firewall_enabled=False,
            firewall_allowed=False,
            is_domain_joined=False,
            domain_name="WORKGROUP",
            rdp_group_members=[],
            local_ips=["192.168.1.100"],
        )
        res = rdp.test_rdp_readiness()
        self.assertTrue(res.success, res.details)
        self.assertIn("已关闭", res.details)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.subprocess.Popen")
    def test_launch_mstsc_test(self, mock_popen, _mock_win) -> None:
        res = rdp.launch_mstsc_test(target_host="127.0.0.2", port=33890)
        self.assertTrue(res.success)
        mock_popen.assert_called_once_with(["mstsc.exe", "/v:127.0.0.2:33890"])


class TestVersionMetadata(unittest.TestCase):
    """版本信息模块测试。"""

    def test_version_fields(self) -> None:
        self.assertRegex(version.APP_VERSION, r"^v\d+\.\d+\.\d+$")
        self.assertEqual(version.APP_LICENSE, "MIT License")
        self.assertTrue(version.APP_REPO_URL.startswith("https://github.com/"))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_is_firewall_enabled_all_off(self, mock_cmd, _mock_win) -> None:
        mock_cmd.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=0, stdout="STATE : 4 RUNNING", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="Domain=False;Private=False;Public=False", stderr=""),
        ]
        self.assertFalse(rdp.is_firewall_enabled())


class TestRdpWrapAndForceFirewallOff(unittest.TestCase):
    """RDP Wrapper 集成管理与强制关闭防火墙测试。"""

    def test_check_ini_supports_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ini_file = os.path.join(tmpdir, "rdpwrap.ini")
            with open(ini_file, "w", encoding="utf-8") as f:
                f.write("[Main]\nUpdated=2026-01-01\n[10.0.19041.3636]\nSingleUserPatch.x64=1\n")
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_file, "10.0.19041.3636"))
            self.assertFalse(rdpwrap.check_ini_supports_version(ini_file, "10.0.22621.9999"))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._write_reg_dword")
    def test_set_multi_session_enabled(self, mock_write, _mock_admin, _mock_win) -> None:
        res = rdpwrap.set_multi_session_enabled(True)
        self.assertTrue(res.success)
        mock_write.assert_called_once_with(rdp.TS_REG_PATH, "fSingleSessionPerUser", 0)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["[正常] TermService -> RUNNING"]))
    def test_start_required_rdp_services(self, _mock_ensure, _mock_admin, _mock_win) -> None:
        res = rdp.start_required_rdp_services()
        self.assertTrue(res.success)
        self.assertIn("已启动", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.is_firewall_enabled", return_value=False)
    def test_disable_all_firewalls(self, _mock_fw, mock_cmd, _mock_admin, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="Ok.", stderr="")
        res = rdp.disable_all_firewalls()
        self.assertTrue(res.success)
        self.assertIn("强制关闭", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_force_refresh_group_policy(self, mock_cmd, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="Updating policy...\nComputer Policy update has completed successfully.",
            stderr="",
        )
        res = rdp.force_refresh_group_policy()
        self.assertTrue(res.success)
        self.assertIn("gpupdate /force", res.message)
        mock_cmd.assert_called_once_with(["gpupdate", "/force"], timeout=35, input_text="N\nN\n")

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager._write_reg_expand_str")
    @patch("rdp_manager.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    def test_uninstall_rdpwrap_restores_termsrv(self, _mock_restart, mock_write_str, _mock_admin, _mock_win) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            res = rdpwrap.uninstall_rdpwrap(install_dir=tmpdir)
            self.assertTrue(res.success)
            mock_write_str.assert_called_once_with(
                rdpwrap.TERMSRV_SVC_PARAM_REG,
                "ServiceDll",
                r"%SystemRoot%\System32\termsrv.dll",
            )

    def test_decode_cmd_bytes_gbk_and_utf8(self) -> None:
        gbk_bytes = "正在更新策略...\r\n计算机策略更新成功完成。".encode("gbk")
        self.assertIn("计算机策略更新成功完成", rdp._decode_cmd_bytes(gbk_bytes))
        utf8_bytes = "远程桌面服务已启动".encode("utf-8")
        self.assertIn("远程桌面服务已启动", rdp._decode_cmd_bytes(utf8_bytes))
        utf16_bytes = "Remote Desktop Services".encode("utf-16")
        self.assertIn("Remote Desktop Services", rdp._decode_cmd_bytes(utf16_bytes))

    def test_decode_cmd_bytes_cjk_all_locales(self) -> None:
        samples = [
            ("cp950", "電腦原則更新已成功完成。"),
            ("cp932", "コンピューター ポリシーの更新が正常に完了しました。"),
            ("cp949", "컴퓨터 정책 업데이트를 완료했습니다."),
            ("gb18030", "计算机策略更新成功完成。"),
        ]
        for cp, text in samples:
            with patch("rdp_manager._get_windows_codepages", return_value=[cp]):
                decoded = rdp._decode_cmd_bytes(text.encode(cp))
                self.assertEqual(decoded, text, f"{cp} 解码失败")

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager._download_bytes", side_effect=OSError("getaddrinfo failed"))
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_update_rdpwrap_ini_offline_fallback(
        self,
        _mock_sleep,
        _mock_restart,
        mock_cmd,
        _mock_dl,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmpdir:
            res = rdpwrap.update_rdpwrap_ini(install_dir=tmpdir)
            self.assertTrue(res.success, res.message)
            self.assertTrue(os.path.exists(os.path.join(tmpdir, "rdpwrap.ini")))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager.rdp._run_cmd")
    @patch("rdpwrap_manager.rdp.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_auto_adapt_termsrv_version(
        self,
        _mock_sleep,
        _mock_restart,
        mock_cmd,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmpdir:
            ini_path = os.path.join(tmpdir, "rdpwrap.ini")
            with open(ini_path, "w", encoding="utf-8") as f:
                f.write(
                    "[Main]\nUpdated=2026-01-01\n"
                    "[10.0.19041.3636]\nSingleUserPatch.x64=1\nSingleUserOffset.x64=1234\n"
                    "[10.0.19041.3636-SLInit]\nbInitialized.x64=ABCD\n"
                )
            res = rdpwrap.auto_adapt_termsrv_version(install_dir=tmpdir, termsrv_version="10.0.19041.9999")
            self.assertTrue(res.success, res.message)
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_path, "10.0.19041.9999"))
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_path, "10.0.19041.9999-SLInit"))
            self.assertTrue(rdpwrap.is_version_auto_adapted(ini_path, "10.0.19041.9999"))
            self.assertFalse(rdpwrap.is_version_auto_adapted(ini_path, "10.0.19041.3636"))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager.rdp._run_cmd")
    @patch("rdpwrap_manager.set_multi_session_enabled", return_value=rdp.ActionResult(True, "OK"))
    @patch("rdpwrap_manager.update_rdpwrap_ini", return_value=rdp.ActionResult(True, "INI OK"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_install_rdpwrap_already_installed_repairs(
        self,
        _mock_sleep,
        _mock_ini,
        _mock_multi,
        mock_cmd,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="[*] RDP Wrapper Library is already installed.", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="Uninstalled", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="Installed", stderr=""),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for fname in ("RDPWInst.exe", "rdpwrap.dll"):
                with open(os.path.join(tmpdir, fname), "wb") as f:
                    f.write(b"MZ")
            res = rdpwrap.install_rdpwrap(install_dir=tmpdir)
            self.assertTrue(res.success, res.message)
            self.assertEqual(mock_cmd.call_count, 3)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_is_firewall_enabled_netsh_fallback(self, mock_cmd, _mock_win) -> None:
        mock_cmd.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=0, stdout="STATE : 4 RUNNING", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="err"),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout="Domain Profile Settings:\nState OFF\nPrivate Profile Settings:\nState OFF\n",
                stderr="",
            ),
        ]
        self.assertFalse(rdp.is_firewall_enabled())


class TestRdpWrapAndForceFirewallOff(unittest.TestCase):
    """RDP Wrapper 集成管理与强制关闭防火墙测试。"""

    def test_check_ini_supports_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ini_file = os.path.join(tmpdir, "rdpwrap.ini")
            with open(ini_file, "w", encoding="utf-8") as f:
                f.write("[Main]\nUpdated=2026-01-01\n[10.0.19041.3636]\nSingleUserPatch.x64=1\n")
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_file, "10.0.19041.3636"))
            self.assertFalse(rdpwrap.check_ini_supports_version(ini_file, "10.0.22621.9999"))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._write_reg_dword")
    def test_set_multi_session_enabled(self, mock_write, _mock_admin, _mock_win) -> None:
        res = rdpwrap.set_multi_session_enabled(True)
        self.assertTrue(res.success)
        mock_write.assert_called_once_with(rdp.TS_REG_PATH, "fSingleSessionPerUser", 0)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager.ensure_rdp_services_running", return_value=(True, ["[正常] TermService -> RUNNING"]))
    def test_start_required_rdp_services(self, _mock_ensure, _mock_admin, _mock_win) -> None:
        res = rdp.start_required_rdp_services()
        self.assertTrue(res.success)
        self.assertIn("已启动", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.is_firewall_enabled", return_value=False)
    def test_disable_all_firewalls(self, _mock_fw, mock_cmd, _mock_admin, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="Ok.", stderr="")
        res = rdp.disable_all_firewalls()
        self.assertTrue(res.success)
        self.assertIn("强制关闭", res.message)

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager._run_cmd")
    def test_force_refresh_group_policy(self, mock_cmd, _mock_win) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="Updating policy...\nComputer Policy update has completed successfully.",
            stderr="",
        )
        res = rdp.force_refresh_group_policy()
        self.assertTrue(res.success)
        self.assertIn("gpupdate /force", res.message)
        mock_cmd.assert_called_once_with(["gpupdate", "/force"], timeout=35, input_text="N\nN\n")

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager._write_reg_expand_str")
    @patch("rdp_manager.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    def test_uninstall_rdpwrap_restores_termsrv(self, _mock_restart, mock_write_str, _mock_admin, _mock_win) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            res = rdpwrap.uninstall_rdpwrap(install_dir=tmpdir)
            self.assertTrue(res.success)
            mock_write_str.assert_called_once_with(
                rdpwrap.TERMSRV_SVC_PARAM_REG,
                "ServiceDll",
                r"%SystemRoot%\System32\termsrv.dll",
            )

    def test_decode_cmd_bytes_gbk_and_utf8(self) -> None:
        gbk_bytes = "正在更新策略...\r\n计算机策略更新成功完成。".encode("gbk")
        self.assertIn("计算机策略更新成功完成", rdp._decode_cmd_bytes(gbk_bytes))
        utf8_bytes = "远程桌面服务已启动".encode("utf-8")
        self.assertIn("远程桌面服务已启动", rdp._decode_cmd_bytes(utf8_bytes))
        utf16_bytes = "Remote Desktop Services".encode("utf-16")
        self.assertIn("Remote Desktop Services", rdp._decode_cmd_bytes(utf16_bytes))

    def test_decode_cmd_bytes_cjk_all_locales(self) -> None:
        samples = [
            ("cp950", "電腦原則更新已成功完成。"),
            ("cp932", "コンピューター ポリシーの更新が正常に完了しました。"),
            ("cp949", "컴퓨터 정책 업데이트를 완료했습니다."),
            ("gb18030", "计算机策略更新成功完成。"),
        ]
        for cp, text in samples:
            with patch("rdp_manager._get_windows_codepages", return_value=[cp]):
                decoded = rdp._decode_cmd_bytes(text.encode(cp))
                self.assertEqual(decoded, text, f"{cp} 解码失败")

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager._download_bytes", side_effect=OSError("getaddrinfo failed"))
    @patch("rdp_manager._run_cmd")
    @patch("rdp_manager.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_update_rdpwrap_ini_offline_fallback(
        self,
        _mock_sleep,
        _mock_restart,
        mock_cmd,
        _mock_dl,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmpdir:
            res = rdpwrap.update_rdpwrap_ini(install_dir=tmpdir)
            self.assertTrue(res.success, res.message)
            self.assertTrue(os.path.exists(os.path.join(tmpdir, "rdpwrap.ini")))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager.rdp._run_cmd")
    @patch("rdpwrap_manager.rdp.restart_termservice", return_value=rdp.ActionResult(True, "OK", "Restarted"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_auto_adapt_termsrv_version(
        self,
        _mock_sleep,
        _mock_restart,
        mock_cmd,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmpdir:
            ini_path = os.path.join(tmpdir, "rdpwrap.ini")
            with open(ini_path, "w", encoding="utf-8") as f:
                f.write(
                    "[Main]\nUpdated=2026-01-01\n"
                    "[10.0.19041.3636]\nSingleUserPatch.x64=1\nSingleUserOffset.x64=1234\n"
                    "[10.0.19041.3636-SLInit]\nbInitialized.x64=ABCD\n"
                )
            res = rdpwrap.auto_adapt_termsrv_version(install_dir=tmpdir, termsrv_version="10.0.19041.9999")
            self.assertTrue(res.success, res.message)
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_path, "10.0.19041.9999"))
            self.assertTrue(rdpwrap.check_ini_supports_version(ini_path, "10.0.19041.9999-SLInit"))
            self.assertTrue(rdpwrap.is_version_auto_adapted(ini_path, "10.0.19041.9999"))
            self.assertFalse(rdpwrap.is_version_auto_adapted(ini_path, "10.0.19041.3636"))

    @patch("rdp_manager.is_windows", return_value=True)
    @patch("rdp_manager.is_admin", return_value=True)
    @patch("rdpwrap_manager.rdp._run_cmd")
    @patch("rdpwrap_manager.set_multi_session_enabled", return_value=rdp.ActionResult(True, "OK"))
    @patch("rdpwrap_manager.update_rdpwrap_ini", return_value=rdp.ActionResult(True, "INI OK"))
    @patch("rdpwrap_manager.time.sleep", return_value=None)
    def test_install_rdpwrap_already_installed_repairs(
        self,
        _mock_sleep,
        _mock_ini,
        _mock_multi,
        mock_cmd,
        _mock_admin,
        _mock_win,
    ) -> None:
        mock_cmd.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="[*] RDP Wrapper Library is already installed.", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="Uninstalled", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="Installed", stderr=""),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for fname in ("RDPWInst.exe", "rdpwrap.dll"):
                with open(os.path.join(tmpdir, fname), "wb") as f:
                    f.write(b"MZ")
            res = rdpwrap.install_rdpwrap(install_dir=tmpdir)
            self.assertTrue(res.success, res.message)
            self.assertEqual(mock_cmd.call_count, 3)


if __name__ == "__main__":
    unittest.main()
