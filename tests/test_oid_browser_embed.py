import sys

import pytest

from cmk_addons.plugins.custom_snmp_monitor.lib import oid_browser_embed

gui_html = pytest.importorskip("cmk.gui.htmllib.html", reason="needs Checkmk's GUI code")
from cmk.gui.exceptions import MKUserError  # noqa: E402
from cmk.gui.htmllib.tag_rendering import render_element, render_start_tag  # noqa: E402


class _Writer:
    """Stand-in for the request-bound HTML writer of the GUI."""

    def __init__(self) -> None:
        self.written: list[str] = []

    def iframe(self, content: str, **attrs: str) -> None:
        self.written.append(str(render_element("iframe", content, **attrs)))

    def input(self, name: str, type_: str, **attrs: str) -> None:
        # what HTMLGenerator.input() writes
        self.written.append(str(render_start_tag("input", close_tag=True, type_=type_, name=name, **attrs)))


def _picker():  # type: ignore[no-untyped-def]
    form = oid_browser_embed.oid_picker_form(title="OID", help_text="help")
    assert form is not None
    return form.valuespec  # type: ignore[attr-defined]


def test_renders_value_input_and_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    writer = _Writer()
    monkeypatch.setattr(gui_html, "html", writer)
    _picker().render_input("legacy_varprefix_x", ".1.3.6.1.2.1.1.3.0")

    value_input, frame = writer.written
    assert f'name="{oid_browser_embed.VALUE_INPUT_NAME}"' in value_input
    assert 'value=".1.3.6.1.2.1.1.3.0"' in value_input
    assert f'class="{oid_browser_embed.VALUE_INPUT_CLASS}"' in value_input
    assert "readonly" in value_input
    assert frame.startswith("<iframe ")
    assert 'src="local/custom_snmp_monitor/oid_browser.html?v=@CSM_VERSION@&amp;embedded=1&amp;picker=1"' in frame


@pytest.mark.parametrize(
    "request_vars",
    [
        # Checkmk sends back another varprefix than the one the input was rendered with
        {oid_browser_embed.VALUE_INPUT_NAME: " .1.3.6.1.2.1.1.3.0 "},
        # input rendered by an older version of the package, named after the varprefix
        {"legacy_varprefix_template": ".1.3.6.1.2.1.1.3.0"},
    ],
)
def test_reads_the_selected_oid(monkeypatch: pytest.MonkeyPatch, request_vars: dict[str, str]) -> None:
    class _Request:
        def get_str_input(self, varname: str, deflt: str | None = None) -> str | None:
            return request_vars.get(varname, deflt)

    import cmk.gui.http

    monkeypatch.setattr(cmk.gui.http, "request", _Request())
    assert _picker().from_html_vars("legacy_varprefix_template") == ".1.3.6.1.2.1.1.3.0"


def test_value_and_validation() -> None:
    picker = _picker()
    assert picker.default_value() == ""
    assert picker.value_to_html(".1.3.6.1.2.1.1.3.0") == ".1.3.6.1.2.1.1.3.0"
    assert picker.value_to_html("") == "(no OID selected)"
    picker.validate_value(".1.3.6.1.2.1.1.3.0", "x")
    with pytest.raises(MKUserError, match="Select an OID"):
        picker.validate_value("", "x")
    with pytest.raises(MKUserError, match="not a numeric OID"):
        picker.validate_value("sysDescr", "x")


def test_falls_back_to_a_text_field_when_internals_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "cmk.gui.form_specs.unstable", None)  # import fails
    assert oid_browser_embed.oid_picker_form(title="OID", help_text="") is None

    from cmk.rulesets.v1.form_specs import String

    from cmk_addons.plugins.custom_snmp_monitor.rulesets import custom_snmp_monitor

    browser_choice = custom_snmp_monitor._oid().elements[1]
    assert browser_choice.name == "browser"
    assert isinstance(browser_choice.parameter_form, String)


def test_rule_offers_the_browser_choice() -> None:
    from cmk_addons.plugins.custom_snmp_monitor.rulesets import custom_snmp_monitor

    oid = custom_snmp_monitor._oid()
    assert [e.name for e in oid.elements] == ["manual", "browser"]
    assert type(oid.elements[1].parameter_form).__name__ == "LegacyValueSpec"
    assert oid.migrate is not None
    assert oid.migrate(".1.3.6.1.2.1.1.3.0") == ("manual", ".1.3.6.1.2.1.1.3.0")
    assert oid.migrate(("browser", ".1.3")) == ("browser", ".1.3")
