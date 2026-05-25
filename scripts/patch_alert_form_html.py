"""Inject ``value="1"`` into alert-form checkbox inputs.

UCC framework bug: ``commands/modular_alert_builder/.../html_templates/checkbox.html``
emits

    <input type="checkbox" name="..." id="..." />

with no ``value`` attribute. Splunk's own modular alerts (e.g.
``splunk_instrumentation/default/data/ui/alerts/outputtelemetry.html``) always
emit ``value="1"``. When the attribute is absent, Splunk Web's saved-search
"Save As → Alert" modal silently drops the checkbox parameter on save -- the
Save button does nothing visible to the user, the alert action is configured
without the checkbox value persisting, and there are no errors in
``web_access.log`` or ``splunkd.log``. REST POSTs to
``/servicesNS/.../saved/searches`` with ``...param.attach_csv=on|1|true``
work fine; this is purely the web-UI form handler.

Workaround: post-process the UCC-generated alert HTML and inject ``value="1"``
on every checkbox ``<input>``. Idempotent so a second build is a no-op.

Fixes upstream when this lands:
https://github.com/splunk/addonfactory-ucc-generator/blob/main/splunk_add_on_ucc_framework/templates/html_templates/checkbox.html
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Match every <input ...> tag. Captures the attribute block (everything
# between "<input" and the closing ">") so we can decide per-tag whether to
# rewrite. Non-greedy on the attribute body so we never span past the first
# closing '>'. Tag may be self-closing ("/>") or plain (">").
_INPUT_TAG_RE = re.compile(
    r"""<input\b              # opening
        (?P<attrs>[^>]*?)      # attribute block, non-greedy, never crosses '>'
        \s*/?>                 # closing, self-closing or not
    """,
    re.VERBOSE | re.IGNORECASE,
)


def _attrs_have_type_checkbox(attrs: str) -> bool:
    return re.search(r'\btype\s*=\s*["\']checkbox["\']', attrs, re.IGNORECASE) is not None


def _attrs_have_value(attrs: str) -> bool:
    return re.search(r"\bvalue\s*=", attrs, re.IGNORECASE) is not None


def patch_html(html: str) -> tuple[str, int]:
    """Return (patched_html, count_of_patches).

    Walks every ``<input ...>`` tag; for those with ``type="checkbox"`` and
    no existing ``value=``, appends ``value="1"``. Leaves all other inputs
    (text, hidden, radio, etc.) untouched. Idempotent.
    """
    patches = 0

    def _rewrite(match: re.Match) -> str:
        nonlocal patches
        full = match.group(0)
        attrs = match.group("attrs")
        if not _attrs_have_type_checkbox(attrs):
            return full
        if _attrs_have_value(attrs):
            return full
        # Normalize trailing whitespace inside the tag then append value="1".
        # Preserve self-closing vs non-self-closing.
        if full.rstrip().endswith("/>"):
            head = full.rstrip()[:-2].rstrip()
            patches += 1
            return f'{head} value="1" />'
        # Non-self-closing
        head = full.rstrip()[:-1].rstrip()
        patches += 1
        return f'{head} value="1">'

    return _INPUT_TAG_RE.sub(_rewrite, html), patches


def patch_file(path: Path) -> int:
    original = path.read_text(encoding="utf-8")
    patched, n = patch_html(original)
    if patched != original:
        path.write_text(patched, encoding="utf-8")
    return n


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "paths",
        nargs="+",
        help="Alert HTML file(s) or directories to scan (recurses into directories).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress per-file output (still prints summary line).",
    )
    args = parser.parse_args(argv)

    targets: list[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            targets.extend(sorted(p.rglob("*.html")))
        elif p.is_file():
            targets.append(p)
        else:
            print(f"skip (not found): {p}", file=sys.stderr)

    total_patches = 0
    for tgt in targets:
        try:
            n = patch_file(tgt)
        except OSError as e:
            print(f"ERROR {tgt}: {e}", file=sys.stderr)
            return 1
        if n and not args.quiet:
            print(f"patched {n} checkbox(es) in {tgt}")
        total_patches += n
    if not args.quiet:
        print(f"patched {total_patches} checkbox(es) across {len(targets)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
