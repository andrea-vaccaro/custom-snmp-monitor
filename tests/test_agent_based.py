import json
from collections.abc import Sequence
from typing import Any

import pytest

from cmk.agent_based.v2 import IgnoreResults, Metric, Result, Service, State

from cmk_addons.plugins.custom_snmp_monitor.agent_based import custom_snmp_monitor as plugin


def _section(*metrics: dict[str, Any], service: str = "S") -> plugin.Section:
    line = json.dumps({"service_name": service, "metrics": list(metrics)})
    return plugin.parse_custom_snmp_monitor([[line]])


def _metric(value: str | None, **kwargs: Any) -> dict[str, Any]:
    return {"name": "m", "oid": ".1.3.6.1.2.1.1.3.0", "value": value, **kwargs}


def _check(section: plugin.Section, item: str = "S") -> Sequence[object]:
    return list(plugin.check_custom_snmp_monitor(item, section))


@pytest.fixture(autouse=True)
def value_store(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    store: dict[str, Any] = {}
    monkeypatch.setattr(plugin, "get_value_store", lambda: store)
    return store


def test_discovery_one_service_per_configured_service() -> None:
    section = {
        **_section(_metric("1"), service="Temperature"),
        **_section(_metric("2"), service="Power"),
    }
    assert list(plugin.discover_custom_snmp_monitor(section)) == [
        Service(item="Temperature"),
        Service(item="Power"),
    ]


def test_removed_service_yields_nothing() -> None:
    assert _check(_section(_metric("1")), item="gone") == []


@pytest.mark.parametrize(
    "value, expected_state",
    [("10", State.OK), ("40", State.WARN), ("55", State.CRIT), ("4", State.WARN), ("1", State.CRIT)],
)
def test_levels(value: str, expected_state: State) -> None:
    section = _section(
        _metric(
            value,
            title="Temp",
            unit="°C",
            levels_upper=["fixed", [40, 50]],
            levels_lower=["fixed", [5, 2]],
        )
    )
    result, metric = _check(section)
    assert isinstance(result, Result) and result.state is expected_state
    assert result.summary.startswith(f"Temp: {value} °C")
    assert metric == Metric("m", float(value), levels=(40.0, 50.0))


def test_scale() -> None:
    (result, metric) = _check(_section(_metric("2305", scale=0.1, unit="V")))
    assert result == Result(state=State.OK, summary="m: 230.50 V")
    assert metric == Metric("m", 230.5)


def test_missing_and_non_numeric() -> None:
    assert _check(_section(_metric(None, missing_state=1))) == [
        Result(state=State.WARN, summary="m: OID .1.3.6.1.2.1.1.3.0 not found")
    ]
    assert _check(_section(_metric("abc", missing_state=2))) == [
        Result(state=State.CRIT, summary="m: value 'abc' is not numeric")
    ]


def test_counter_rate(monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter([100.0, 160.0])
    monkeypatch.setattr(plugin.time, "time", lambda: next(times))
    first = _check(_section(_metric("1000", value_type="counter", unit="B")))
    assert len(first) == 1 and isinstance(first[0], IgnoreResults)

    second = _check(_section(_metric("1600", value_type="counter", unit="B")))
    assert second == [Result(state=State.OK, summary="m: 10 B/s"), Metric("m", 10.0)]


def test_counter_wrap_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter([100.0, 160.0])
    monkeypatch.setattr(plugin.time, "time", lambda: next(times))
    _check(_section(_metric("1000", value_type="counter")))
    (result,) = _check(_section(_metric("10", value_type="counter")))
    assert isinstance(result, IgnoreResults)


@pytest.mark.parametrize(
    "pattern, value, expected_state",
    [
        (None, "anything", State.OK),
        ("^up$", "up", State.OK),
        ("^up$", "down", State.WARN),
        ("(?i)cisco", "CISCO IOS", State.OK),
        ("Version 1[5-7]", "Firmware Version 16.2", State.OK),
    ],
)
def test_text(pattern: str | None, value: str, expected_state: State) -> None:
    (result,) = _check(
        _section(_metric(value, value_type="text", pattern=pattern, mismatch_state=1))
    )
    assert isinstance(result, Result) and result.state is expected_state


def test_text_output_stays_on_one_line() -> None:
    section = _section(_metric("Cisco | IOS\nline two", value_type="text", pattern="^Linux", title="System"))
    assert _check(section) == [
        Result(state=State.CRIT, summary="System: Cisco / IOS line two (expected to match '^Linux')")
    ]


def test_several_metrics_in_one_service() -> None:
    section = _section(
        _metric("21", name="inlet", oid=".1.1"),
        _metric(None, name="outlet", oid=".1.2"),
        _metric("Linux", name="descr", oid=".1.3", value_type="text"),
    )
    results = _check(section)
    assert [r.state for r in results if isinstance(r, Result)] == [
        State.OK,
        State.UNKNOWN,
        State.OK,
    ]
    assert [m.name for m in results if isinstance(m, Metric)] == ["inlet"]


def _mapping(**entries: str | float) -> list[dict[str, object]]:
    return [
        {"snmp_value": snmp, "type": "text" if isinstance(to, str) else "number", "value": to}
        for snmp, to in entries.items()
    ]


def test_gauge_mapped_to_text_has_no_levels_or_metric() -> None:
    section = _section(
        _metric("1", title="Link", levels_upper=["fixed", [0, 0]], value_mapping=_mapping(**{"1": "up"}))
    )
    assert _check(section) == [Result(state=State.OK, summary="Link: up")]


def test_unmapped_value_is_used_as_it_is() -> None:
    section = _section(_metric("7", value_mapping=_mapping(**{"1": "up"})))
    assert _check(section) == [Result(state=State.OK, summary="m: 7"), Metric("m", 7.0)]


def test_text_mapped_to_number_gets_levels() -> None:
    section = _section(
        _metric("degraded", levels_upper=["fixed", [1, 2]], value_mapping=_mapping(ok=0, degraded=1.0))
    )
    (result, metric) = _check(section)
    assert isinstance(result, Result) and result.state is State.WARN
    assert metric == Metric("m", 1.0, levels=(1.0, 2.0))


def test_mapped_text_of_text_metric_is_matched_against_the_pattern() -> None:
    section = _section(
        _metric("2", value_type="text", pattern="^up$", mismatch_state=2, value_mapping=_mapping(**{"1": "up", "2": "down"}))
    )
    assert _check(section) == [Result(state=State.CRIT, summary="m: down (expected to match '^up$')")]


def test_number_mapping_of_text_metric_is_shown_as_text() -> None:
    section = _section(_metric("x", value_type="text", value_mapping=_mapping(x=2.5)))
    assert _check(section) == [Result(state=State.OK, summary="m: 2.50")]


def test_counter_mapped_to_text_skips_the_rate(value_store: dict[str, Any]) -> None:
    section = _section(_metric("n/a", value_type="counter", value_mapping=_mapping(**{"n/a": "not available"})))
    assert _check(section) == [Result(state=State.OK, summary="m: not available")]
    assert value_store == {}


def test_missing_oid_is_not_mapped() -> None:
    section = _section(_metric(None, value_mapping=_mapping(**{"": "empty"})))
    (result,) = _check(section)
    assert isinstance(result, Result) and result.state is State.UNKNOWN


def _stated(entries: list[dict[str, object]], **states: int) -> list[dict[str, object]]:
    return [{**e, "state": states.get(str(e["snmp_value"]))} for e in entries]


def test_mapping_state_of_gauge_mapped_to_text() -> None:
    mapping = _stated(_mapping(**{"1": "up", "2": "down"}), **{"2": 2})
    assert _check(_section(_metric("2", title="Link", value_mapping=mapping))) == [
        Result(state=State.CRIT, summary="Link: down")
    ]
    assert _check(_section(_metric("1", title="Link", value_mapping=mapping))) == [
        Result(state=State.OK, summary="Link: up")
    ]


def test_worse_levels_win_over_the_mapping_state() -> None:
    mapping = _stated(_mapping(x=5.0, y=100.0), x=1, y=1)
    levels = {"levels_upper": ["fixed", [50, 90]]}
    (result, metric) = _check(_section(_metric("x", value_mapping=mapping, **levels)))
    assert isinstance(result, Result) and result.state is State.WARN
    assert metric == Metric("m", 5.0, levels=(50.0, 90.0))
    (result, _) = _check(_section(_metric("y", value_mapping=mapping, **levels)))
    assert isinstance(result, Result) and result.state is State.CRIT


def test_mapping_state_of_text_metric_with_pattern() -> None:
    mapping = _stated(_mapping(**{"3": "testing"}), **{"3": 1})
    section = _section(_metric("3", value_type="text", pattern="^(up|testing)$", value_mapping=mapping))
    assert _check(section) == [Result(state=State.WARN, summary="m: testing")]


def test_mapping_state_keeps_counter_rate_ignore(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugin.time, "time", lambda: 100.0)
    mapping = _stated(_mapping(**{"1000": 1000.0}), **{"1000": 2})
    (result,) = _check(_section(_metric("1000", value_type="counter", value_mapping=mapping)))
    assert isinstance(result, IgnoreResults)
