import json
from types import SimpleNamespace

from nettacker.core.module import Module
from nettacker.core.template import TemplateLoader


def _build_options(skip_service_discovery=False):
    return SimpleNamespace(
        modules_extra_args=None,
        skip_service_discovery=skip_service_discovery,
        excluded_ports=None,
        time_sleep_between_requests=0,
        thread_per_host=1,
    )


def test_load_does_not_raise_keyerror_for_unlisted_undiscovered_library(monkeypatch):
    module_template = {
        "payloads": [
            {
                "library": "socket",
                "steps": [{"port": 9000, "timeout": 3.0, "response": {"conditions": {}}}],
            }
        ]
    }
    port_scan_template = {
        "payloads": [
            {
                "steps": [
                    {
                        "response": {
                            "conditions": {"service": {"http": {}, "ssh": {}}}
                        }
                    }
                ]
            }
        ]
    }

    def fake_load(self):
        if self.name == "port_scan":
            return port_scan_template
        return module_template

    monkeypatch.setattr(TemplateLoader, "load", fake_load)
    monkeypatch.setattr("nettacker.core.module.find_events", lambda target, mod, scan_id: [])

    module = Module("custom_socket_scan", _build_options(), "127.0.0.1", "scan1", 0, 1, 1)
    module.load()

    assert len(module.module_content["payloads"]) == 1
    assert module.module_content["payloads"][0]["steps"][0]["port"] == 9000


def test_load_applies_discovered_ports_and_prunes_missing_discovered_services(monkeypatch):
    module_template = {
        "payloads": [
            {
                "library": "http",
                "steps": [{"port": 80, "timeout": 3.0, "response": {"conditions": {}}}],
            },
            {
                "library": "ssh",
                "steps": [{"port": 22, "timeout": 3.0, "response": {"conditions": {}}}],
            },
        ]
    }
    port_scan_template = {
        "payloads": [
            {
                "steps": [
                    {
                        "response": {
                            "conditions": {"service": {"http": {}, "ssh": {}}}
                        }
                    }
                ]
            }
        ]
    }

    def fake_load(self):
        if self.name == "port_scan":
            return port_scan_template
        return module_template

    discovered_events = [
        json.dumps({"port": 8080, "response": {"conditions_results": {"http": ["Apache"]}}})
    ]

    monkeypatch.setattr(TemplateLoader, "load", fake_load)
    monkeypatch.setattr(
        "nettacker.core.module.find_events", lambda target, mod, scan_id: discovered_events
    )

    module = Module("multi_service_scan", _build_options(), "127.0.0.1", "scan2", 0, 1, 1)
    module.load()

    assert len(module.module_content["payloads"]) == 1
    assert module.module_content["payloads"][0]["library"] == "http"
    assert module.module_content["payloads"][0]["steps"][0]["port"] == [8080]
