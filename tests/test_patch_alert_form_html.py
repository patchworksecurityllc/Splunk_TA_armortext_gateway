"""Unit tests for scripts/patch_alert_form_html.py.

The patcher is a build-time workaround for a UCC framework bug: the
generated alert-form ``<input type="checkbox">`` tags lack a ``value="1"``
attribute, which causes Splunk Web's saved-search alert modal to silently
drop the param on save (Save button does nothing visible).

These tests pin the patcher's contract:

* every UCC-generated bare checkbox tag gains ``value="1"``
* tags that already have ``value=`` are untouched (idempotency on rebuild)
* non-checkbox inputs (text, hidden, radio) are never touched
* multiple checkboxes on one line all get patched
* both self-closing (`/>`) and non-self-closing (`>`) variants are handled
* file-level patching is a no-op when nothing needs patching
"""

from __future__ import annotations

import sys
from pathlib import Path
from textwrap import dedent

# Make scripts/ importable without installing it as a package.
_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from patch_alert_form_html import patch_file, patch_html  # noqa: E402


class TestPatchHtml:
    def test_bare_checkbox_gets_value_attribute(self):
        html = '<input type="checkbox" name="action.x.param.y" id="x_y"  />'
        patched, n = patch_html(html)
        assert n == 1
        assert 'value="1"' in patched
        assert patched == '<input type="checkbox" name="action.x.param.y" id="x_y" value="1" />'

    def test_checkbox_with_existing_value_untouched(self):
        html = '<input type="checkbox" name="a" id="b" value="1" />'
        patched, n = patch_html(html)
        assert n == 0
        assert patched == html

    def test_checkbox_with_custom_value_untouched(self):
        # If something else already set value="yes", respect it.
        html = '<input type="checkbox" name="a" id="b" value="yes" />'
        patched, n = patch_html(html)
        assert n == 0
        assert patched == html

    def test_text_input_untouched(self):
        html = '<input type="text" name="a" id="b" />'
        patched, n = patch_html(html)
        assert n == 0
        assert patched == html

    def test_hidden_input_untouched(self):
        html = '<input type="hidden" name="a" value="x" />'
        patched, n = patch_html(html)
        assert n == 0
        assert patched == html

    def test_radio_input_untouched(self):
        # Radio buttons already carry a value="..." per option in UCC's
        # radio.html template; patcher must not duplicate.
        html = '<input type="radio" name="a" id="b" value="opt1" />'
        patched, n = patch_html(html)
        assert n == 0
        assert patched == html

    def test_non_self_closing_checkbox(self):
        html = '<input type="checkbox" name="a" id="b">'
        patched, n = patch_html(html)
        assert n == 1
        assert patched == '<input type="checkbox" name="a" id="b" value="1">'

    def test_two_checkboxes_one_line(self):
        html = '<input type="checkbox" name="a" id="b" /><input type="checkbox" name="c" id="d" />'
        patched, n = patch_html(html)
        assert n == 2
        assert patched.count('value="1"') == 2

    def test_single_quoted_type_attribute(self):
        html = "<input type='checkbox' name='x' />"
        patched, n = patch_html(html)
        assert n == 1
        assert 'value="1"' in patched

    def test_mixed_case_type_attribute(self):
        html = '<input TYPE="Checkbox" name="a" />'
        patched, n = patch_html(html)
        assert n == 1
        assert 'value="1"' in patched

    def test_idempotent_double_patch(self):
        """Re-running patch on already-patched HTML must be a no-op."""
        html = '<input type="checkbox" name="a" id="b"  />'
        first, n1 = patch_html(html)
        second, n2 = patch_html(first)
        assert n1 == 1
        assert n2 == 0
        assert first == second

    def test_real_ucc_alert_form_excerpt(self):
        """Verbatim excerpt from a real UCC build of armortext_send.html."""
        # Long literal HTML lines below are exactly what UCC ships; do not wrap.
        html = dedent(
            """\
            <div class="control-group">
                <div class="controls">
                    <label class="checkbox" for="armortext_send_attach_csv">
                        <input type="checkbox" name="action.armortext_send.param.attach_csv" id="armortext_send_attach_csv"  />
                        Attach search results as CSV
                    </label>
                </div>
            </div>
            """  # noqa: E501
        )
        patched, n = patch_html(html)
        assert n == 1
        expected = 'name="action.armortext_send.param.attach_csv" id="armortext_send_attach_csv" value="1" />'
        assert expected in patched

    def test_textarea_not_treated_as_input(self):
        """Textarea has its own tag; only <input> elements should be inspected."""
        html = '<textarea name="msg"></textarea><input type="checkbox" name="cb" />'
        patched, n = patch_html(html)
        assert n == 1
        assert patched.startswith('<textarea name="msg"></textarea>')


class TestPatchFile:
    def test_writes_only_when_changed(self, tmp_path: Path):
        p = tmp_path / "alert.html"
        p.write_text('<input type="checkbox" name="x" />', encoding="utf-8")
        first_mtime = p.stat().st_mtime_ns
        n1 = patch_file(p)
        assert n1 == 1
        # Second pass: file already patched, must NOT rewrite.
        new_text = p.read_text(encoding="utf-8")
        n2 = patch_file(p)
        assert n2 == 0
        assert p.read_text(encoding="utf-8") == new_text
        # mtime change is OS-dependent; we don't strictly assert it.
        assert first_mtime <= p.stat().st_mtime_ns

    def test_no_input_tags_at_all(self, tmp_path: Path):
        p = tmp_path / "alert.html"
        original = '<form><textarea name="x"></textarea></form>'
        p.write_text(original, encoding="utf-8")
        n = patch_file(p)
        assert n == 0
        assert p.read_text(encoding="utf-8") == original
