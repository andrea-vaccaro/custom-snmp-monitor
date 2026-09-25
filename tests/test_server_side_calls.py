import json

import pytest

from cmk.server_side_calls.v1 import HostConfig, IPv4Config, Secret, SpecialAgentCommand

from cmk_addons.plugins.custom_snmp_monitor.server_side_calls.custom_snmp_monitor import (
    special_agent_custom_snmp_monitor,
)

HOST = HostConfig(name="switch01", ipv4_config=IPv4Config(address="192.0.2.10"))

METRIC = {
    "name": "temp",
    "oid": ".1.3.6.1.4.1.9.9.13.1.3.1.3.1",
    "value_type": ("gauge", {"levels_upper": ("fixed", (40.0, 50.0))}),
}


def _commands(params: dict, host: HostConfig = HOST) -> list[SpecialAgentCommand]:
    return list(special_agent_custom_snmp_monitor(params, host))


def _params(*metrics: dict, version: tuple = ("v2c", {"community": Secret(1)}), **conn: object) -> dict:
    return {
        "connection": {"version": version, **conn},
        "services": [{"service_name": "S", "metrics": list(metrics)}],
    }


def test_one_command_per_host_with_all_services_on_stdin() -> None:
    params = {
        "connection": {"version": ("v2c", {"community": Secret(1)}), "port": 1161},
        "services": [
            {"service_name": "Temperature", "metrics": [METRIC]},
            {"service_name": "Other", "metrics": [{**METRIC, "name": "x"}]},
        ],
    }
    (command,) = _commands(params)

    args = list(command.command_arguments)
    assert args[args.index("--address") + 1] == "192.0.2.10"
    assert args[args.index("--port") + 1] == "1161"
    assert args[args.index("--snmp-version") + 1] == "2c"
    assert args[args.index("--community-id") + 1] == Secret(1)

    assert command.stdin is not None
    config = json.loads(command.stdin)
    assert [s["service_name"] for s in config["services"]] == ["Temperature", "Other"]


def test_numeric_metric_is_flattened() -> None:
    (command,) = _commands(_params(METRIC))
    assert command.stdin is not None
    (definition,) = json.loads(command.stdin)["services"][0]["metrics"]
    assert definition == {
        "name": "temp",
        "oid": ".1.3.6.1.4.1.9.9.13.1.3.1.3.1",
        "title": None,
        "missing_state": 3,
        "value_type": "gauge",
        "scale": 1.0,
        "unit": None,
        "levels_upper": ["fixed", [40.0, 50.0]],
        "levels_lower": ["no_levels", None],
        "value_mapping": [],
    }


def test_value_mapping_is_flattened() -> None:
    mapping = [
        {"snmp_value": "1", "mapped_value": ("text", "up")},
        {"snmp_value": "2", "mapped_value": ("number", 0.5), "state": 2},
    ]
    (command,) = _commands(_params({**METRIC, "value_mapping": mapping}))
    assert command.stdin is not None
    (definition,) = json.loads(command.stdin)["services"][0]["metrics"]
    assert definition["value_mapping"] == [
        {"snmp_value": "1", "type": "text", "value": "up", "state": None},
        {"snmp_value": "2", "type": "number", "value": 0.5, "state": 2},
    ]


def test_text_metric() -> None:
    (command,) = _commands(
        _params({"name": "d", "oid": ".1.3.6.1.2.1.1.1", "value_type": ("text", {"pattern": "^Cisco"})})
    )
    assert command.stdin is not None
    (definition,) = json.loads(command.stdin)["services"][0]["metrics"]
    assert (definition["value_type"], definition["pattern"], definition["mismatch_state"]) == (
        "text",
        "^Cisco",
        2,
    )
    assert "levels_upper" not in definition


def test_v3_auth_priv_passes_secrets_by_reference() -> None:
    version = (
        "v3",
        {
            "security_name": "monitor",
            "security_level": (
                "authPriv",
                {
                    "auth_protocol": "sha_256",
                    "auth_password": Secret(2),
                    "priv_protocol": "aes_256",
                    "priv_password": Secret(3),
                },
            ),
            "context": "ctx",
        },
    )
    (command,) = _commands(_params(METRIC, version=version, address="10.0.0.1"))
    args = list(command.command_arguments)
    assert args[args.index("--address") + 1] == "10.0.0.1"
    assert args[args.index("--security-level") + 1] == "authPriv"
    assert args[args.index("--auth-protocol") + 1] == "SHA-256"
    assert args[args.index("--priv-protocol") + 1] == "AES-256"
    assert args[args.index("--auth-password-id") + 1] == Secret(2)
    assert args[args.index("--priv-password-id") + 1] == Secret(3)
    assert args[args.index("--context") + 1] == "ctx"


def test_v3_no_auth_has_no_secrets() -> None:
    version = ("v3", {"security_name": "u", "security_level": ("noAuthNoPriv", None)})
    (command,) = _commands(_params(METRIC, version=version))
    args = list(command.command_arguments)
    assert not any(isinstance(a, Secret) for a in args)
    assert "--auth-protocol" not in args


def test_host_without_ip_requires_address() -> None:
    with pytest.raises(ValueError, match="no IP address"):
        _commands(_params(METRIC), HostConfig(name="noip"))


@pytest.mark.parametrize(
    "oid",
    [
        ("manual", ".1.3.6.1.2.1.1.3.0"),
        ("browser", ".1.3.6.1.2.1.1.3.0"),
        ".1.3.6.1.2.1.1.3.0",  # rules saved before the choice existed
    ],
)
def test_oid_choice(oid: object) -> None:
    (command,) = _commands(_params({**METRIC, "oid": oid}))
    assert command.stdin is not None
    (definition,) = json.loads(command.stdin)["services"][0]["metrics"]
    assert definition["oid"] == ".1.3.6.1.2.1.1.3.0"


def test_ignores_the_former_rule_level_oid_browser() -> None:
    (command,) = _commands({**_params(METRIC), "oid_browser": None})
    assert command.stdin is not None
