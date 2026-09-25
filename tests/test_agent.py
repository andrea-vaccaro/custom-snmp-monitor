import io
import json
from types import ModuleType

import pytest


def _args(agent: ModuleType, *extra: str):  # type: ignore[no-untyped-def]
    return agent.parse_arguments(["--address", "a", "--community", "public", *extra])


def test_parse_snmpget_output(agent: ModuleType) -> None:
    output = (
        ".1.3.6.1.2.1.1.3.0 = 12345\n"
        '.1.3.6.1.2.1.1.5.0 = "my host"\n'
        ".1.3.6.1.2.1.99.0 = No Such Object available on this agent at this OID\n"
        ".1.3.6.1.2.1.98.0 = No Such Instance currently exists at this OID\n"
    )
    assert agent.parse_snmpget_output(output) == {
        ".1.3.6.1.2.1.1.3.0": "12345",
        ".1.3.6.1.2.1.1.5.0": "my host",
    }


def test_parse_multiline_and_escaped_strings(agent: ModuleType) -> None:
    output = (
        '.1.3.6.1.2.1.1.1.0 = "Cisco IOS Software\n'
        "Technical Support: http://www.cisco.com\n"
        'Compiled by \\"prod_rel\\""\n'
        ".1.3.6.1.2.1.1.3.0 = 42\n"
    )
    assert agent.parse_snmpget_output(output) == {
        ".1.3.6.1.2.1.1.1.0": "Cisco IOS Software\nTechnical Support: http://www.cisco.com\n"
        'Compiled by "prod_rel"',
        ".1.3.6.1.2.1.1.3.0": "42",
    }


def test_snmp_conf_quotes_secrets(agent: ModuleType) -> None:
    args = agent.parse_arguments(
        ["--address", "a", "--snmp-version", "2c", "--community", 'se"c\\ret']
    )
    assert agent.build_snmp_conf(args) == 'defVersion 2c\ndefCommunity "se\\"c\\\\ret"\n'


def test_snmp_target(agent: ModuleType) -> None:
    assert agent.snmp_target("192.0.2.1", 161) == "udp:192.0.2.1:161"
    assert agent.snmp_target("2001:db8::1", 161) == "udp6:[2001:db8::1]:161"
    assert agent.snmp_target("switch.example.com", 1161) == "udp:switch.example.com:1161"


def test_snmp_get_falls_back_to_scalar_instance(
    agent: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    device = {".1.3.6.1.2.1.1.1.0": "descr", ".1.3.6.1.2.1.1.3.0": "42"}
    requests: list[list[str]] = []

    def fake_run_snmpget(args: object, env: object, oids: list[str]) -> dict[str, str]:
        requests.append(list(oids))
        return {oid: device[oid] for oid in oids if oid in device}

    monkeypatch.setattr(agent, "_run_snmpget", fake_run_snmpget)
    values = agent.snmp_get(
        _args(agent), [".1.3.6.1.2.1.1.1", ".1.3.6.1.2.1.1.3.0", ".1.3.6.1.2.1.99"]
    )
    assert values == {".1.3.6.1.2.1.1.1": "descr", ".1.3.6.1.2.1.1.3.0": "42"}
    assert requests[1] == [".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.99.0"]


CONFIG = {
    "services": [
        {
            "service_name": "Temperature",
            "metrics": [
                {"name": "inlet", "oid": "1.3.6.1.4.1.9.1", "value_type": "gauge"},
                {"name": "outlet", "oid": ".1.3.6.1.4.1.9.2", "value_type": "gauge"},
            ],
        },
        {
            "service_name": "System",
            "metrics": [{"name": "descr", "oid": ".1.3.6.1.2.1.1.1", "value_type": "text"}],
        },
    ]
}


def test_main_fetches_all_oids_once_and_prints_section(
    agent: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    requests: list[list[str]] = []

    def fake_snmp_get(args: object, oids: list[str]) -> dict[str, str]:
        requests.append(list(oids))
        return {".1.3.6.1.4.1.9.1": "21", ".1.3.6.1.2.1.1.1": "Linux"}

    monkeypatch.setattr(agent, "snmp_get", fake_snmp_get)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(CONFIG)))
    assert agent.main(["--address", "a", "--community", "public"]) == 0

    assert requests == [[".1.3.6.1.2.1.1.1", ".1.3.6.1.4.1.9.1", ".1.3.6.1.4.1.9.2"]]
    header, *lines = capsys.readouterr().out.splitlines()
    assert header == "<<<custom_snmp_monitor:sep(0)>>>"
    temperature, system = (json.loads(line) for line in lines)
    assert temperature["service_name"] == "Temperature"
    assert [(m["oid"], m["value"]) for m in temperature["metrics"]] == [
        (".1.3.6.1.4.1.9.1", "21"),
        (".1.3.6.1.4.1.9.2", None),
    ]
    assert system["metrics"][0]["value"] == "Linux"


def test_main_splits_large_requests(agent: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[int] = []
    monkeypatch.setattr(agent, "snmp_get", lambda args, oids: requests.append(len(oids)) or {})
    config = {
        "services": [
            {"service_name": "S", "metrics": [{"name": f"m{i}", "oid": f".1.3.6.{i}"} for i in range(70)]}
        ]
    }
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(config)))
    assert agent.main(["--address", "a", "--community", "public"]) == 0
    assert requests == [32, 32, 6]


def test_main_reports_snmp_errors(
    agent: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing_snmp_get(args: object, oids: object) -> dict[str, str]:
        raise RuntimeError("Timeout: No Response from udp:a:161.")

    monkeypatch.setattr(agent, "snmp_get", failing_snmp_get)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(CONFIG)))
    assert agent.main(["--address", "a", "--community", "public"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Timeout: No Response" in captured.err
