"""Rasterize per-finding screenshot evidence ("ss evidence") into PNG images.

This is an optional feature built on Playwright, so pentest screenshot evidence
can be exported as real image files instead of copy/pasted from the HTML report.
"""

from pathlib import Path

from ad_kit.core.console import print_warning
from ad_kit.core.finding import Finding
from ad_kit.reporting.html import screenshot_card_image_html

try:
    from playwright.sync_api import sync_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without the optional extra
    PLAYWRIGHT_AVAILABLE = False

_INSTALL_HINT = (
    "Screenshot image export needs the optional 'playwright' dependency and its "
    "Chromium browser. Install both with: "
    "pip install ad-kit[images] && playwright install chromium"
)


def export_screenshot_images(findings: list[Finding], directory: Path) -> int:
    """Render each finding's captured screenshot card(s) to a PNG under ``directory/images``.

    Findings with no captured screenshot evidence are skipped. Returns the number
    of images written. Prints a warning and writes nothing if Playwright (or its
    browser) is not installed, rather than failing the report run.
    """
    if not PLAYWRIGHT_AVAILABLE:
        print_warning(_INSTALL_HINT)
        return 0

    pending = [
        (finding.id, content)
        for finding in findings
        if (content := screenshot_card_image_html(finding)) is not None
    ]
    if not pending:
        return 0

    images_dir = directory / "images"
    images_dir.mkdir(parents=True, exist_ok=True)
    written = 0
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                for finding_id, content in pending:
                    page.set_content(content)
                    page.locator("#capture").screenshot(
                        path=str(images_dir / f"{finding_id}.png")
                    )
                    written += 1
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 - best-effort optional export
        print_warning(f"Screenshot image export failed: {exc}. {_INSTALL_HINT}")
    return written
