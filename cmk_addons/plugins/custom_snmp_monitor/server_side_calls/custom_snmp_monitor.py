#!/usr/bin/env python3
"""Translate the "Custom SNMP monitor" rule into the special agent command of a host."""

import json
from collections.abc import Iterable, Sequence
from typing import Literal

from pydantic import BaseModel, field_validator

from cmk.server_side_calls.v1 import HostConfig, Secret, SpecialAgentCommand, SpecialAgentConfig

# Rule choice names -> protocol names understood by net-snmp
_AUTH_PROTOCOLS = {
    "md5": "MD5",
    "sha": "SHA",
    "sha_224": "SHA-224",
    "sha_256": "SHA-256",
    "sha_384": "SHA-384",
    "sha_512": "SHA-512",
}
_PRIV_PROTOCOLS = {"des": "DES", "aes": "AES", "aes_192": "AES-192", "aes_256": "AES-256"}

type _Levels = tuple[Literal["no_levels"], None] | tuple[Literal["fixed"], tuple[float, float]]


class _Community(BaseModel, frozen=True):
    community: Secret


class _Auth(BaseModel, frozen=True):
    auth_protocol: Literal["md5", "sha", "sha_224", "sha_256", "sha_384", "sha_512"]
    auth_password: Secret


class _AuthPriv(_Auth, frozen=True):
    priv_protocol: Literal["des", "aes", "aes_192", "aes_256"]
    priv_password: Secret


class _V3(BaseModel, frozen=True):
    security_name: str
    security_level: (
        tuple[Literal["noAuthNoPriv"], None]
        | tuple[Literal["authNoPriv"], _Auth]
        | tuple[Literal["authPriv"], _AuthPriv]
    )
    context: str | None = None


type _Version = (
    tuple[Literal["v1"], _Community] | tuple[Literal["v2c"], _Community] | tuple[Literal["v3"], _V3]
)


class _Connection(BaseModel, frozen=True):
    version: _Version
    address: str | None = None
    port: int = 161
    timeout: float = 5.0
    retries: int = 1


class _Numeric(BaseModel, frozen=True):
    scale: float = 1.0
    unit: str | None = None
    levels_upper: _Levels = ("no_levels", None)
    levels_lower: _Levels = ("no_levels", None)


class _Text(BaseModel, frozen=True):
    pattern: str | None = None
    mismatch_state: Literal[0, 1, 2, 3] = 2


class _ValueMapping(BaseModel, frozen=True):
    snmp_value: str
    mapped_value: tuple[Literal["text"], str] | tuple[Literal["number"], float]
    state: Literal[0, 1, 2, 3] | None = None


class _Metric(BaseModel, frozen=True):
    name: str
    # ("manual" | "browser", OID) - or just the OID in rules saved before that choice existed.
    oid: str
    title: str | None = None
    value_type: (
        tuple[Literal["gauge"], _Numeric]
        | tuple[Literal["counter"], _Numeric]
        | tuple[Literal["text"], _Text]
    ) = ("gauge", _Numeric())
    value_mapping: Sequence[_ValueMapping] = ()
    missing_state: Literal[0, 1, 2, 3] = 3

    @field_validator("oid", mode="before")
    @classmethod
    def _oid_of_choice(cls, value: object) -> object:
        match value:
            case ("manual" | "browser", str(oid)):
                return oid
        return value

    def check_definition(self) -> dict[str, object]:
        """The flat metric definition passed through the special agent to the check plugin."""
        type_name, options = self.value_type
        return {
            "name": self.name,
            "oid": self.oid,
            "title": self.title,
            "missing_state": self.missing_state,
            "value_type": type_name,
            "value_mapping": [
                {
                    "snmp_value": m.snmp_value,
                    "type": m.mapped_value[0],
                    "value": m.mapped_value[1],
                    "state": m.state,
                }
                for m in self.value_mapping
            ],
            **options.model_dump(),
        }


class _Service(BaseModel, frozen=True):
    service_name: str
    metrics: Sequence[_Metric]


class CustomSnmpMonitorParams(BaseModel, frozen=True):
    connection: _Connection
    services: Sequence[_Service]


def _credential_args(version: _Version) -> list[str | Secret]:
    match version:
        case ("v1" | "v2c") as name, _Community(community=community):
            return ["--snmp-version", name.removeprefix("v"), "--community-id", community]
        case "v3", _V3() as v3:
            args: list[str | Secret] = [
                "--snmp-version",
                "3",
                "--security-name",
                v3.security_name,
                "--security-level",
                v3.security_level[0],
            ]
            if v3.context:
                args += ["--context", v3.context]
            if isinstance(auth := v3.security_level[1], _Auth):
                args += [
                    "--auth-protocol",
                    _AUTH_PROTOCOLS[auth.auth_protocol],
                    "--auth-password-id",
                    auth.auth_password,
                ]
            if isinstance(auth, _AuthPriv):
                args += [
                    "--priv-protocol",
                    _PRIV_PROTOCOLS[auth.priv_protocol],
                    "--priv-password-id",
                    auth.priv_password,
                ]
            return args
    raise ValueError(f"Unsupported SNMP version: {version[0]}")


def _resolve_address(connection: _Connection, host_config: HostConfig) -> str:
    if connection.address:
        return connection.address
    try:
        if address := host_config.primary_ip_config.address:
            return address
    except ValueError:
        pass
    raise ValueError(
        f"Custom SNMP monitor: host {host_config.name} has no IP address, "
        "configure 'Address to query' in the rule"
    )


def _commands(
    params: CustomSnmpMonitorParams, host_config: HostConfig
) -> Iterable[SpecialAgentCommand]:
    connection = params.connection
    config = {
        "services": [
            {
                "service_name": service.service_name,
                "metrics": [m.check_definition() for m in service.metrics],
            }
            for service in params.services
        ]
    }
    yield SpecialAgentCommand(
        command_arguments=[
            "--address",
            _resolve_address(connection, host_config),
            "--port",
            str(connection.port),
            "--timeout",
            str(connection.timeout),
            "--retries",
            str(connection.retries),
            *_credential_args(connection.version),
        ],
        # The definitions can get long; stdin keeps them off the command line.
        stdin=json.dumps(config),
    )


special_agent_custom_snmp_monitor = SpecialAgentConfig(
    name="custom_snmp_monitor",
    parameter_parser=CustomSnmpMonitorParams.model_validate,
    commands_function=_commands,
)
