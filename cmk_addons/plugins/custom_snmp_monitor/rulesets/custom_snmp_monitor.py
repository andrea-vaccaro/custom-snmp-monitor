#!/usr/bin/env python3
"""Setup rule "Custom SNMP monitor" (special agent).

The rule lets the user define arbitrary services for a host. Every service consists
of one or more metrics, each of them read from a single SNMP OID.
"""

from collections.abc import Callable, Mapping, Sequence

from cmk.rulesets.v1 import Help, Label, Message, Title
from cmk.rulesets.v1.form_specs import (
    CascadingSingleChoice,
    CascadingSingleChoiceElement,
    DefaultValue,
    DictElement,
    Dictionary,
    FieldSize,
    FixedValue,
    Float,
    Integer,
    LevelDirection,
    List,
    MatchingScope,
    Password,
    RegularExpression,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic

from cmk_addons.plugins.custom_snmp_monitor.lib.oid_browser_embed import oid_picker_form

_OID_REGEX = r"^\.?[0-2](\.[0-9]+)+$"
# Static page shipped in the "web" part of the package. Relative to /<site>/check_mk/, and
# written exactly like this because Checkmk only keeps <a href="..." target="..."> links.
_OID_BROWSER_LINK = (
    '<a href="local/custom_snmp_monitor/oid_browser.html" target="_blank">OID browser</a>'
)
_METRIC_NAME_REGEX = r"^[a-zA-Z_][a-zA-Z0-9_]*$"


def _make_unique_validator(
    key: str, message: Message
) -> Callable[[Sequence[Mapping[str, object]]], None]:
    def _validate(entries: Sequence[Mapping[str, object]]) -> None:
        seen: set[object] = set()
        for entry in entries:
            if (value := entry.get(key)) in seen:
                raise validators.ValidationError(message % str(value))
            seen.add(value)

    return _validate


def _auth_protocol() -> SingleChoice:
    return SingleChoice(
        title=Title("Authentication protocol"),
        elements=[
            SingleChoiceElement(name="md5", title=Title("MD5")),
            SingleChoiceElement(name="sha", title=Title("SHA-1")),
            SingleChoiceElement(name="sha_224", title=Title("SHA-224")),
            SingleChoiceElement(name="sha_256", title=Title("SHA-256")),
            SingleChoiceElement(name="sha_384", title=Title("SHA-384")),
            SingleChoiceElement(name="sha_512", title=Title("SHA-512")),
        ],
        prefill=DefaultValue("sha_256"),
    )


def _priv_protocol() -> SingleChoice:
    return SingleChoice(
        title=Title("Privacy protocol"),
        elements=[
            SingleChoiceElement(name="des", title=Title("DES")),
            SingleChoiceElement(name="aes", title=Title("AES-128")),
            SingleChoiceElement(name="aes_192", title=Title("AES-192")),
            SingleChoiceElement(name="aes_256", title=Title("AES-256")),
        ],
        prefill=DefaultValue("aes"),
    )


def _secret(title: Title) -> Password:
    return Password(title=title, custom_validate=(validators.LengthInRange(min_value=1),))


def _auth_elements() -> dict[str, DictElement]:
    return {
        "auth_protocol": DictElement(parameter_form=_auth_protocol(), required=True),
        "auth_password": DictElement(
            parameter_form=_secret(Title("Authentication password")), required=True
        ),
    }


def _snmp_version() -> CascadingSingleChoice:
    community = {
        "community": DictElement(parameter_form=_secret(Title("Community")), required=True)
    }
    return CascadingSingleChoice(
        title=Title("SNMP version and credentials"),
        prefill=DefaultValue("v2c"),
        elements=[
            CascadingSingleChoiceElement(
                name="v2c",
                title=Title("SNMP v2c"),
                parameter_form=Dictionary(elements=community),
            ),
            CascadingSingleChoiceElement(
                name="v1",
                title=Title("SNMP v1"),
                parameter_form=Dictionary(elements=community),
            ),
            CascadingSingleChoiceElement(
                name="v3",
                title=Title("SNMP v3"),
                parameter_form=Dictionary(
                    elements={
                        "security_name": DictElement(
                            parameter_form=String(
                                title=Title("Security name (user)"),
                                custom_validate=(validators.LengthInRange(min_value=1),),
                            ),
                            required=True,
                        ),
                        "security_level": DictElement(
                            parameter_form=CascadingSingleChoice(
                                title=Title("Security level"),
                                prefill=DefaultValue("authPriv"),
                                elements=[
                                    CascadingSingleChoiceElement(
                                        name="noAuthNoPriv",
                                        title=Title("No authentication, no privacy"),
                                        parameter_form=FixedValue(value=None, label=Label("")),
                                    ),
                                    CascadingSingleChoiceElement(
                                        name="authNoPriv",
                                        title=Title("Authentication, no privacy"),
                                        parameter_form=Dictionary(elements=_auth_elements()),
                                    ),
                                    CascadingSingleChoiceElement(
                                        name="authPriv",
                                        title=Title("Authentication and privacy"),
                                        parameter_form=Dictionary(
                                            elements={
                                                **_auth_elements(),
                                                "priv_protocol": DictElement(
                                                    parameter_form=_priv_protocol(),
                                                    required=True,
                                                ),
                                                "priv_password": DictElement(
                                                    parameter_form=_secret(
                                                        Title("Privacy pass phrase")
                                                    ),
                                                    required=True,
                                                ),
                                            }
                                        ),
                                    ),
                                ],
                            ),
                            required=True,
                        ),
                        "context": DictElement(
                            parameter_form=String(title=Title("Context name")),
                        ),
                    }
                ),
            ),
        ],
    )


def _connection() -> Dictionary:
    return Dictionary(
        title=Title("SNMP connection"),
        elements={
            "version": DictElement(parameter_form=_snmp_version(), required=True),
            "address": DictElement(
                parameter_form=String(
                    title=Title("Address to query"),
                    help_text=Help(
                        "IP address or DNS name to send the SNMP requests to. "
                        "By default the primary IP address of the monitored host is used."
                    ),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "port": DictElement(
                parameter_form=Integer(
                    title=Title("UDP port"),
                    prefill=DefaultValue(161),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "timeout": DictElement(
                parameter_form=TimeSpan(
                    title=Title("Timeout per request"),
                    displayed_magnitudes=[TimeMagnitude.SECOND, TimeMagnitude.MILLISECOND],
                    prefill=DefaultValue(5.0),
                    custom_validate=(validators.NumberInRange(min_value=0.1),),
                ),
            ),
            "retries": DictElement(
                parameter_form=Integer(
                    title=Title("Number of retries"),
                    prefill=DefaultValue(1),
                    custom_validate=(validators.NumberInRange(min_value=0, max_value=10),),
                ),
            ),
        },
    )


def _oid_text() -> String:
    return String(
        title=Title("OID"),
        field_size=FieldSize.LARGE,
        custom_validate=(
            validators.MatchRegex(
                _OID_REGEX,
                Message("Enter a numeric OID, e.g. .1.3.6.1.2.1.1.3.0"),
            ),
        ),
    )


def _migrate_oid(value: object) -> tuple[str, object]:
    # Rules saved before the OID browser choice stored the OID as plain text.
    if isinstance(value, str):
        return ("manual", value)
    if isinstance(value, tuple) and len(value) == 2:
        return value
    raise TypeError(f"Invalid OID: {value!r}")


def _oid() -> CascadingSingleChoice:
    picker = oid_picker_form(
        title="OID",
        help_text=(
            "Walk a host with its Checkmk SNMP settings (or open a walk file), then click "
            "<b>Select</b> next to an OID. This also sets the value type and, if still empty, "
            "the metric name."
        ),
    )
    return CascadingSingleChoice(
        title=Title("OID"),
        help_text=Help(
            "Numeric OID of the value to read, including the index, "
            "e.g. <tt>.1.3.6.1.2.1.2.2.1.10.1</tt> for the first row of a table. "
            "For scalar objects the trailing <tt>.0</tt> is optional: if the OID "
            "does not exist, the check retries it with <tt>.0</tt> appended. "
            "Enter it, or select it from a walk of a host in the OID browser."
        ),
        prefill=DefaultValue("manual"),
        migrate=_migrate_oid,
        elements=[
            CascadingSingleChoiceElement(
                name="manual",
                title=Title("Enter the OID"),
                parameter_form=_oid_text(),
            ),
            CascadingSingleChoiceElement(
                name="browser",
                title=Title("Select from the OID browser"),
                # Without the embedding (other Checkmk versions): a text field, so that saved
                # rules keep working. The page is still linked from the rule's help text.
                parameter_form=picker if picker is not None else _oid_text(),
            ),
        ],
    )


def _numeric_elements() -> dict[str, DictElement]:
    return {
        "scale": DictElement(
            parameter_form=Float(
                title=Title("Scale factor"),
                help_text=Help(
                    "The value read via SNMP (or its rate) is multiplied by this factor, "
                    "e.g. 0.1 for values reported in tenths of a degree."
                ),
                prefill=DefaultValue(1.0),
            ),
        ),
        "unit": DictElement(
            parameter_form=String(
                title=Title("Unit"),
                help_text=Help("Unit shown next to the value, e.g. <tt>°C</tt> or <tt>V</tt>."),
                field_size=FieldSize.SMALL,
            ),
        ),
        "levels_upper": DictElement(
            parameter_form=SimpleLevels[float](
                title=Title("Upper levels"),
                level_direction=LevelDirection.UPPER,
                form_spec_template=Float(),
                prefill_fixed_levels=DefaultValue((80.0, 90.0)),
            ),
        ),
        "levels_lower": DictElement(
            parameter_form=SimpleLevels[float](
                title=Title("Lower levels"),
                level_direction=LevelDirection.LOWER,
                form_spec_template=Float(),
                prefill_fixed_levels=DefaultValue((10.0, 5.0)),
            ),
        ),
    }


def _text_elements() -> dict[str, DictElement]:
    return {
        "pattern": DictElement(
            parameter_form=RegularExpression(
                title=Title("Expected text"),
                help_text=Help(
                    "Regular expression the value must match somewhere, e.g. "
                    "<tt>^up$</tt> or <tt>Version 1[5-7]</tt>. Matching is case sensitive; "
                    "prefix the expression with <tt>(?i)</tt> to ignore case. "
                    "Without an expression the text is only shown."
                ),
                predefined_help_text=MatchingScope.INFIX,
            ),
        ),
        "mismatch_state": DictElement(
            parameter_form=ServiceState(
                title=Title("State if the text does not match"),
                prefill=DefaultValue(ServiceState.CRIT),
            ),
        ),
    }


def _value_mapping() -> List[Mapping[str, object]]:
    return List(
        title=Title("Value mapping"),
        help_text=Help(
            "Replace certain SNMP values with values of your own, e.g. <tt>1</tt> with "
            "<tt>up</tt> and <tt>2</tt> with <tt>down</tt>. The SNMP value is compared as "
            "text and must match exactly. The mapped value takes the place of the SNMP value "
            "and can be of another type: a text replacing the value of a gauge or counter is "
            "shown as it is, without levels or graph; a number is evaluated by the value type "
            "as if the device had returned it. Values without a mapping are used as they are. "
            "A mapping can also set the state of the metric, e.g. <i>CRIT</i> for "
            "<tt>down</tt>: the metric then gets this state or, if the levels or the expected "
            "text give a worse one, that one."
        ),
        element_template=Dictionary(
            title=Title("Mapping"),
            elements={
                "snmp_value": DictElement(
                    parameter_form=String(
                        title=Title("SNMP value"),
                        field_size=FieldSize.MEDIUM,
                    ),
                    required=True,
                ),
                "mapped_value": DictElement(
                    parameter_form=CascadingSingleChoice(
                        title=Title("Mapped value"),
                        prefill=DefaultValue("text"),
                        elements=[
                            CascadingSingleChoiceElement(
                                name="text",
                                title=Title("Text"),
                                parameter_form=String(field_size=FieldSize.MEDIUM),
                            ),
                            CascadingSingleChoiceElement(
                                name="number",
                                title=Title("Number"),
                                parameter_form=Float(),
                            ),
                        ],
                    ),
                    required=True,
                ),
                "state": DictElement(
                    parameter_form=ServiceState(
                        title=Title("State"),
                        help_text=Help(
                            "State of the metric while the SNMP value is the mapped one, "
                            "unless the levels or the expected text give a worse one."
                        ),
                        prefill=DefaultValue(ServiceState.OK),
                    ),
                ),
            },
        ),
        add_element_label=Label("Add mapping"),
        custom_validate=(
            _make_unique_validator(
                "snmp_value", Message("The SNMP value '%s' is mapped more than once.")
            ),
        ),
    )


# The OID browser of a metric fills it by finding these element titles in the rule form:
# "SNMP metric", "Metrics", "Metric name", "Value type" (and the order of the value types:
# gauge, counter, text). Keep FORM_TITLES in web/htdocs/.../oid_browser.js in sync.
def _metric() -> Dictionary:
    return Dictionary(
        title=Title("SNMP metric"),
        elements={
            "name": DictElement(
                parameter_form=String(
                    title=Title("Metric name"),
                    help_text=Help(
                        "Internal name of the metric, used for the performance data and graphs "
                        "and for remembering counter values. "
                        "Only letters, digits and underscores are allowed, e.g. "
                        "<tt>temperature_inlet</tt>."
                    ),
                    field_size=FieldSize.MEDIUM,
                    custom_validate=(
                        validators.MatchRegex(
                            _METRIC_NAME_REGEX,
                            Message(
                                "Use only letters, digits and underscores, "
                                "and do not start with a digit."
                            ),
                        ),
                    ),
                ),
                required=True,
            ),
            "oid": DictElement(parameter_form=_oid(), required=True),
            "title": DictElement(
                parameter_form=String(
                    title=Title("Display name"),
                    help_text=Help(
                        "Name shown in the service summary. Defaults to the metric name."
                    ),
                ),
            ),
            "value_type": DictElement(
                parameter_form=CascadingSingleChoice(
                    title=Title("Value type"),
                    help_text=Help(
                        "<i>Gauge</i> reports the value as it is. Use <i>Counter</i> for "
                        "ever-increasing values such as octet counters: the check then reports "
                        "the rate of change per second. <i>Text</i> shows a string value and "
                        "can check it against a regular expression; it creates no graph."
                    ),
                    prefill=DefaultValue("gauge"),
                    elements=[
                        CascadingSingleChoiceElement(
                            name="gauge",
                            title=Title("Gauge (absolute value)"),
                            parameter_form=Dictionary(elements=_numeric_elements()),
                        ),
                        CascadingSingleChoiceElement(
                            name="counter",
                            title=Title("Counter (rate per second)"),
                            parameter_form=Dictionary(elements=_numeric_elements()),
                        ),
                        CascadingSingleChoiceElement(
                            name="text",
                            title=Title("Text"),
                            parameter_form=Dictionary(elements=_text_elements()),
                        ),
                    ],
                ),
                required=True,
            ),
            "value_mapping": DictElement(parameter_form=_value_mapping()),
            "missing_state": DictElement(
                parameter_form=ServiceState(
                    title=Title("State if the OID is missing or has no numeric value"),
                    help_text=Help(
                        "Used if the device does not return the OID, or if a gauge or counter "
                        "returns a value that is not a number."
                    ),
                    prefill=DefaultValue(ServiceState.UNKNOWN),
                ),
            ),
        },
    )


def _service() -> Dictionary:
    return Dictionary(
        title=Title("Service"),
        elements={
            "service_name": DictElement(
                parameter_form=String(
                    title=Title("Service name"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
                required=True,
            ),
            "metrics": DictElement(
                parameter_form=List(
                    title=Title("Metrics"),
                    element_template=_metric(),
                    add_element_label=Label("Add metric"),
                    editable_order=True,
                    custom_validate=(
                        validators.LengthInRange(
                            min_value=1, error_msg=Message("Define at least one metric.")
                        ),
                        _make_unique_validator(
                            "name", Message("The metric name '%s' is used more than once.")
                        ),
                    ),
                ),
                required=True,
            ),
        },
    )


def _parameter_form() -> Dictionary:
    return Dictionary(
        help_text=Help(
            "Create services that read arbitrary values via SNMP. Each service can contain "
            "several metrics, each one read from its own OID, with optional levels. "
            "A special agent fetches all OIDs of a host in each check cycle, using the "
            "credentials configured here, independently of the SNMP settings of the host. "
            "The host must be set to use API integrations (<i>Checkmk agent / API "
            "integrations</i> in the host properties). New or renamed services appear after "
            "a service discovery. If several rules match a host, only the first one applies. "
            "To find OIDs, walk a host in the %s."
        )
        % _OID_BROWSER_LINK,
        # Rules saved with pre-release versions contain the former rule-level OID browser element.
        ignored_elements=("oid_browser",),
        elements={
            "connection": DictElement(parameter_form=_connection(), required=True),
            "services": DictElement(
                parameter_form=List(
                    title=Title("Services"),
                    element_template=_service(),
                    add_element_label=Label("Add service"),
                    editable_order=True,
                    custom_validate=(
                        validators.LengthInRange(
                            min_value=1, error_msg=Message("Define at least one service.")
                        ),
                        _make_unique_validator(
                            "service_name",
                            Message("The service name '%s' is used more than once."),
                        ),
                    ),
                ),
                required=True,
            ),
        },
    )


rule_spec_custom_snmp_monitor = SpecialAgent(
    name="custom_snmp_monitor",
    title=Title("Custom SNMP monitor"),
    topic=Topic.NETWORKING,
    parameter_form=_parameter_form,
)
