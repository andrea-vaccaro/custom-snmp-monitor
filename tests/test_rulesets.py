import pytest

from cmk.rulesets.v1.form_specs import Dictionary, List, validators
from cmk.rulesets.v1.rule_specs import SpecialAgent

from cmk_addons.plugins.custom_snmp_monitor.rulesets.custom_snmp_monitor import (
    _make_unique_validator,
    rule_spec_custom_snmp_monitor,
)
from cmk.rulesets.v1 import Message


def test_rule_spec_builds() -> None:
    form = rule_spec_custom_snmp_monitor.parameter_form()
    assert isinstance(form, Dictionary)
    assert {"connection", "services"} <= set(form.elements)
    assert rule_spec_custom_snmp_monitor.name == "custom_snmp_monitor"
    assert isinstance(rule_spec_custom_snmp_monitor, SpecialAgent)


def test_services_list_rejects_duplicate_service_names() -> None:
    services = rule_spec_custom_snmp_monitor.parameter_form().elements["services"].parameter_form
    assert isinstance(services, List)
    value = [{"service_name": "A", "metrics": []}, {"service_name": "A", "metrics": []}]
    with pytest.raises(validators.ValidationError):
        for validate in services.custom_validate or ():
            validate(value)


def test_unique_validator_accepts_distinct_names() -> None:
    _make_unique_validator("name", Message("dup %s"))([{"name": "a"}, {"name": "b"}])


def test_titles_used_by_the_embedded_oid_browser() -> None:
    """oid_browser.js (FORM_TITLES, VALUE_TYPE_INDEX) finds the fields by these titles."""
    localize = lambda s: s  # noqa: E731
    services = rule_spec_custom_snmp_monitor.parameter_form().elements["services"].parameter_form
    metrics = services.element_template.elements["metrics"].parameter_form
    assert metrics.title.localize(localize) == "Metrics"
    metric = metrics.element_template
    assert metric.title.localize(localize) == "SNMP metric"
    assert metric.elements["name"].parameter_form.title.localize(localize) == "Metric name"
    value_type = metric.elements["value_type"].parameter_form
    assert value_type.title.localize(localize) == "Value type"
    assert [e.name for e in value_type.elements] == ["gauge", "counter", "text"]


def test_value_mapping_rejects_duplicate_snmp_values() -> None:
    services = rule_spec_custom_snmp_monitor.parameter_form().elements["services"].parameter_form
    metric = services.element_template.elements["metrics"].parameter_form.element_template
    mapping = metric.elements["value_mapping"].parameter_form
    assert isinstance(mapping, List)
    assert [e.name for e in mapping.element_template.elements["mapped_value"].parameter_form.elements] == [
        "text",
        "number",
    ]
    value = [
        {"snmp_value": "1", "mapped_value": ("text", "up")},
        {"snmp_value": "1", "mapped_value": ("number", 1.0)},
    ]
    with pytest.raises(validators.ValidationError):
        for validate in mapping.custom_validate or ():
            validate(value)
