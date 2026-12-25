import os
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from nettacker.config import Config
from nettacker.core import app as app_module
from nettacker.core.app import Nettacker


def _make_nettacker():
    """Build a Nettacker instance without running __init__, to unit-test methods in isolation."""
    return Nettacker.__new__(Nettacker)


def test_check_dependencies_accepts_win32(monkeypatch):
    """win32 must not trigger die_failure() -- this is the Windows-compat fix under test."""
    monkeypatch.setattr(app_module.sys, "platform", "win32")
    mock_die_failure = MagicMock(side_effect=SystemExit)
    monkeypatch.setattr(app_module, "die_failure", mock_die_failure)
    monkeypatch.setattr(Config.path, "tmp_dir", MagicMock())
    monkeypatch.setattr(Config.path, "results_dir", MagicMock())
    monkeypatch.setattr(Config.db, "engine", "sqlite")
    monkeypatch.setattr(Config.path, "new_database_file", MagicMock(exists=lambda: True))

    _make_nettacker().check_dependencies()

    mock_die_failure.assert_not_called()


def test_check_dependencies_rejects_unsupported_platform(monkeypatch):
    """Sanity check: an unsupported platform still dies, proving the win32 test above
    is actually exercising the platform allow-list rather than passing vacuously."""
    monkeypatch.setattr(app_module.sys, "platform", "not-a-real-platform")
    mock_die_failure = MagicMock(side_effect=SystemExit)
    monkeypatch.setattr(app_module, "die_failure", mock_die_failure)

    with pytest.raises(SystemExit):
        _make_nettacker().check_dependencies()

    mock_die_failure.assert_called_once()


def test_scan_target_completes_without_os_ex_ok(monkeypatch):
    """Simulates the real Windows condition (os.EX_OK does not exist) end-to-end
    through scan_target(). Would fail with AttributeError if os.EX_OK were ever
    reintroduced there instead of the plain 0 literal."""
    monkeypatch.delattr(os, "EX_OK", raising=False)

    real_socket_cls = socket.socket
    real_getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(
        app_module, "set_socks_proxy", lambda proxy: (real_socket_cls, real_getaddrinfo)
    )
    fake_module = MagicMock()
    monkeypatch.setattr(app_module, "Module", MagicMock(return_value=fake_module))
    monkeypatch.setattr(app_module, "log", MagicMock())

    nettacker = _make_nettacker()
    nettacker.arguments = SimpleNamespace(socks_proxy=None)

    result = nettacker.scan_target(
        target="127.0.0.1",
        module_name="port_scan",
        scan_id="scan-id",
        process_number=0,
        thread_number=0,
        total_number_threads=1,
    )

    assert result == 0
    fake_module.load.assert_called_once()
    fake_module.generate_loops.assert_called_once()
    fake_module.sort_loops.assert_called_once()
    fake_module.start.assert_called_once()


def test_expand_targets_retains_discovered_subdomains_during_service_discovery(monkeypatch):
    nettacker = _make_nettacker()
    nettacker.arguments = SimpleNamespace(
        targets=["example.com"],
        scan_ip_range=False,
        scan_subdomains=True,
        ping_before_scan=False,
        skip_service_discovery=False,
        selected_modules=["http_status_scan"],
        url_base_path="",
    )

    monkeypatch.setattr(nettacker, "start_scan", lambda scan_id: True)

    def fake_find_events(target, module_name, scan_id):
        if module_name == "subdomain_scan" and target == "example.com":
            return ['{"response": {"conditions_results": {"content": ["api.example.com"]}}}']
        if module_name == "port_scan" and target in {"example.com", "api.example.com"}:
            return ['{"port": 80}']
        return []

    monkeypatch.setattr(app_module, "find_events", fake_find_events)

    expanded = nettacker.expand_targets("scan-sub-port")

    assert set(expanded) == {"example.com", "api.example.com"}
    assert set(nettacker.arguments.targets) == {"example.com", "api.example.com"}


def test_expand_targets_retains_discovered_subdomains_during_ping_before_scan(monkeypatch):
    nettacker = _make_nettacker()
    nettacker.arguments = SimpleNamespace(
        targets=["example.com"],
        scan_ip_range=False,
        scan_subdomains=True,
        ping_before_scan=True,
        skip_service_discovery=True,
        selected_modules=["http_status_scan"],
        url_base_path="",
    )

    monkeypatch.setattr(nettacker, "start_scan", lambda scan_id: True)
    monkeypatch.setattr(app_module.common_utils, "is_running_with_privileges", lambda: True)

    def fake_find_events(target, module_name, scan_id):
        if module_name == "subdomain_scan" and target == "example.com":
            return ['{"response": {"conditions_results": {"content": ["sub.example.com"]}}}']
        if module_name == "icmp_scan" and target == "sub.example.com":
            return ['{"status": "alive"}']
        return []

    monkeypatch.setattr(app_module, "find_events", fake_find_events)

    expanded = nettacker.expand_targets("scan-sub-icmp")

    assert expanded == ["sub.example.com"]
    assert nettacker.arguments.targets == ["sub.example.com"]
