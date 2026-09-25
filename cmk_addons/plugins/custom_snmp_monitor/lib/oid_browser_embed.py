#!/usr/bin/env python3
"""The "Select from the OID browser" choice of a metric's OID in the rule form.

The public rules API (cmk.rulesets.v1) cannot show anything but text and links. This module
uses Checkmk internals that are *not* covered by the plug-in API:

* ``cmk.gui.form_specs.unstable.LegacyValueSpec``, a form spec that wraps an old-style
  ValueSpec; the rule form's frontend inserts the HTML it renders as is and sends the values
  of the inputs in it back to the ValueSpec,
* ``cmk.gui.valuespec.ValueSpec``, the old-style form element API,
* ``cmk.gui.htmllib.html.html``, ``cmk.gui.http.request`` and ``cmk.gui.exceptions``.

The ValueSpec renders a read-only input holding the selected OID and the OID browser page in a
frame below it; the page's "Select" button writes the OID into that input. Checked against
Checkmk 2.5 (and the master branch as of 2026-09). If any of this is missing,
:func:`oid_picker_form` returns ``None`` and the rule offers a plain text field instead.
"""

import re
from typing import Any

from cmk.rulesets.v1.form_specs import FormSpec

# Relative to /<site>/check_mk/, where the rule editor lives. Shipped in the "web" package part.
OID_BROWSER_URL = "local/custom_snmp_monitor/oid_browser.html"
# Stamped in by build_mkp.py. Part of the frame URL: the page is served without caching
# headers, so browsers may keep showing an old one after an update without it.
PACKAGE_VERSION = "@CSM_VERSION@"
# CSS class of the input the page writes the selected OID into (see oid_browser.js).
VALUE_INPUT_CLASS = "csm-oid-picker__value"
# Name of that input. Not the varprefix: for list entries rendered from a saved rule, Checkmk's
# Vue form names the inputs with a random varprefix but sends back the varprefix of the list's
# element template, so the OID would never be found under it. The legacy wrapper sets the
# inputs of one element as request variables at a time, so a fixed name is unambiguous.
VALUE_INPUT_NAME = "csm_oid_picker_value"

_OID = re.compile(r"^\.?[0-2](\.[0-9]+)+$")
_IFRAME_STYLE = (
    "display:block; width:100%; min-width:320px; height:460px; resize:vertical; overflow:auto; "
    "border:1px solid rgba(128,128,128,.4); border-radius:6px; margin-top:6px;"
)


def oid_picker_form(title: str, help_text: str) -> FormSpec[Any] | None:
    """A form spec storing an OID selected in the embedded OID browser, or None if unavailable."""
    try:
        from cmk.gui.exceptions import MKUserError
        from cmk.gui.form_specs.unstable import LegacyValueSpec
        from cmk.gui.htmllib.html import html
        from cmk.gui.http import request
        from cmk.gui.valuespec import ValueSpec
    except Exception:  # noqa: BLE001 - any failure means: no embedding on this version
        return None

    class OidPicker(ValueSpec[str]):  # type: ignore[misc]
        """An OID (str), chosen with the "Select" button of the embedded OID browser."""

        def canonical_value(self) -> str:
            return ""

        def render_input(self, varprefix: str, value: str) -> None:
            html.input(
                name=VALUE_INPUT_NAME,
                type_="text",
                value=value or "",
                readonly="readonly",
                placeholder="Click Select next to an OID in the browser below",
                class_=VALUE_INPUT_CLASS,
                size="50",
            )
            html.iframe(
                "",
                src=f"{OID_BROWSER_URL}?v={PACKAGE_VERSION}&embedded=1&picker=1",
                title="OID browser",
                loading="lazy",
                style=_IFRAME_STYLE,
            )

        def value_to_html(self, value: str) -> str:
            # Used for the rule summary in rule lists: plain text, no frame.
            return value or "(no OID selected)"

        def from_html_vars(self, varprefix: str) -> str:
            value = request.get_str_input(VALUE_INPUT_NAME)
            if value is None:  # rendered by an older version of this package
                value = request.get_str_input(varprefix, "")
            return (value or "").strip()

        def mask(self, value: str) -> str:
            return value

        def value_to_json(self, value: str) -> str:
            return value

        def value_from_json(self, json_value: object) -> str:
            return str(json_value)

        def validate_datatype(self, value: str, varprefix: str) -> None:
            if not isinstance(value, str):
                raise MKUserError(varprefix, "The OID must be a text.")

        def _validate_value(self, value: str, varprefix: str) -> None:
            if not value:
                raise MKUserError(varprefix, "Select an OID in the OID browser.")
            if not _OID.match(value):
                raise MKUserError(varprefix, f"'{value}' is not a numeric OID.")

    try:
        return LegacyValueSpec.wrap(OidPicker(title=title, help=help_text))
    except Exception:  # noqa: BLE001
        return None
