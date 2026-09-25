#!/usr/bin/env python3
"""Section and check plugin for the "Custom SNMP monitor" special agent.

The special agent prints one JSON line per configured service, with the metric
definitions from the rule and the raw SNMP value of each metric (``None`` if the OID
does not exist). This plugin creates one service per line and evaluates its metrics.
A value with a mapping in the rule is replaced by the mapped text or number first; the
state of the mapping, if it has one, applies if it is worse than the evaluated one.
"""

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    get_rate,
    get_value_store,
    GetRateError,
    IgnoreResults,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
)

type Levels = tuple[str, Any]


@dataclass(frozen=True)
class MappedValue:
    value: str | float  # a text or a number, whatever the value type of the metric
    state: State | None = None  # at least this state, whatever levels or the expected text say


type ValueMapping = Mapping[str, MappedValue]


@dataclass(frozen=True)
class MetricData:
    name: str
    oid: str
    title: str
    value_type: str  # "gauge", "counter" or "text"
    value: str | None
    missing_state: State
    scale: float = 1.0
    unit: str = ""
    levels_upper: Levels = ("no_levels", None)
    levels_lower: Levels = ("no_levels", None)
    pattern: str | None = None
    mismatch_state: State = State.CRIT
    value_mapping: ValueMapping = field(default_factory=dict)


type Section = Mapping[str, Sequence[MetricData]]


def _levels(raw: object) -> Levels:
    match raw:
        case ["fixed", [warn, crit]]:
            return ("fixed", (float(warn), float(crit)))
    return ("no_levels", None)


def _value_mapping(raw: object) -> ValueMapping:
    if not isinstance(raw, list):
        return {}
    return {
        entry["snmp_value"]: MappedValue(
            value=float(entry["value"]) if entry["type"] == "number" else str(entry["value"]),
            state=None if entry.get("state") is None else State(entry["state"]),
        )
        for entry in raw
    }


def _metric(raw: Mapping[str, Any]) -> MetricData:
    return MetricData(
        name=raw["name"],
        oid=raw["oid"],
        title=raw.get("title") or raw["name"],
        value_type=raw.get("value_type") or "gauge",
        value=raw.get("value"),
        missing_state=State(raw.get("missing_state", State.UNKNOWN.value)),
        scale=float(raw.get("scale") or 1.0),
        unit=raw.get("unit") or "",
        levels_upper=_levels(raw.get("levels_upper")),
        levels_lower=_levels(raw.get("levels_lower")),
        pattern=raw.get("pattern") or None,
        mismatch_state=State(raw.get("mismatch_state", State.CRIT.value)),
        value_mapping=_value_mapping(raw.get("value_mapping")),
    )


def parse_custom_snmp_monitor(string_table: StringTable) -> Section:
    section: dict[str, list[MetricData]] = {}
    for (line,) in string_table:
        service = json.loads(line)
        section[service["service_name"]] = [_metric(m) for m in service["metrics"]]
    return section


agent_section_custom_snmp_monitor = AgentSection(
    name="custom_snmp_monitor",
    parse_function=parse_custom_snmp_monitor,
)


def discover_custom_snmp_monitor(section: Section) -> DiscoveryResult:
    for service_name in section:
        yield Service(item=service_name)


def _render(value: float, unit: str) -> str:
    text = f"{value:.0f}" if value == int(value) and abs(value) < 1e15 else f"{value:.2f}"
    return f"{text} {unit}" if unit else text


def _check_text(metric: MetricData, value: str) -> CheckResult:
    # Keep the plugin output on one line and out of the way of the perfdata separator.
    text = " ".join(value.split()).replace("|", "/")
    if metric.pattern is None or re.search(metric.pattern, value):
        yield Result(state=State.OK, summary=f"{metric.title}: {text}")
        return
    yield Result(
        state=metric.mismatch_state,
        summary=f"{metric.title}: {text} (expected to match '{metric.pattern}')",
    )


def _check_metric(
    metric: MetricData, value_store: dict[str, Any], now: float
) -> CheckResult:
    if metric.value is None:
        yield Result(state=metric.missing_state, summary=f"{metric.title}: OID {metric.oid} not found")
        return
    if (mapped := metric.value_mapping.get(metric.value)) is None:
        yield from _check_value(metric, metric.value, value_store, now)
        return
    # A mapped text is shown as it is, whatever the value type: a gauge or counter gets no
    # levels or graph. A mapped number is evaluated as if the device had returned it.
    results = (
        _check_text(metric, mapped.value)
        if isinstance(mapped.value, str)
        else _check_value(metric, mapped.value, value_store, now)
    )
    for result in results:
        if isinstance(result, Result) and mapped.state is not None:
            result = Result(
                state=State.worst(result.state, mapped.state),
                summary=result.summary,
                details=result.details,
            )
        yield result


def _check_value(
    metric: MetricData, value: str | float, value_store: dict[str, Any], now: float
) -> CheckResult:
    """Evaluate the SNMP value of a metric (a str), or the number it is mapped to."""
    if metric.value_type == "text":
        yield from _check_text(metric, value if isinstance(value, str) else _render(value, ""))
        return
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            yield Result(
                state=metric.missing_state,
                summary=f"{metric.title}: value '{metric.value}' is not numeric",
            )
            return

    unit = metric.unit
    if metric.value_type == "counter":
        try:
            # Keyed by OID too, so that pointing a metric at another OID starts over.
            value = get_rate(
                value_store, f"{metric.name} ({metric.oid})", now, value, raise_overflow=True
            )
        except GetRateError as exc:
            yield IgnoreResults(f"{metric.title}: {exc}")
            return
        unit = f"{unit}/s" if unit else ""

    yield from check_levels(
        value * metric.scale,
        levels_upper=metric.levels_upper,  # type: ignore[arg-type]
        levels_lower=metric.levels_lower,  # type: ignore[arg-type]
        metric_name=metric.name,
        render_func=lambda v: _render(v, unit),
        label=metric.title,
    )


def check_custom_snmp_monitor(item: str, section: Section) -> CheckResult:
    if (metrics := section.get(item)) is None:
        return  # the service was removed from the rule: "item not found"
    value_store = get_value_store()
    now = time.time()
    for metric in metrics:
        yield from _check_metric(metric, value_store, now)


check_plugin_custom_snmp_monitor = CheckPlugin(
    name="custom_snmp_monitor",
    service_name="%s",
    discovery_function=discover_custom_snmp_monitor,
    check_function=check_custom_snmp_monitor,
)
