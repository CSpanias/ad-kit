"""Rasterize per-finding screenshot evidence ("ss evidence") into PNG images.

This is an optional feature built on Playwright, so pentest screenshot evidence
can be exported as real image files instead of copy/pasted from the HTML report.
"""

import math
from pathlib import Path

from ad_kit.core.console import print_warning
from ad_kit.core.finding import Finding
from ad_kit.reporting.html import screenshot_card_image_pages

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


def _capture_bounds(page: object) -> dict[str, float]:
    """Return the union pixel bounding box of every rendered ``.screenshot-card``.

    Computed from the elements' actual rendered boxes rather than the wrapping
    ``#capture`` container, since that container's own shrink-to-fit width can
    be computed inconsistently across browser builds when content wraps,
    leaving stray whitespace around the cropped screenshot.
    """
    boxes = [
        box
        for box in (locator.bounding_box() for locator in page.locator(".screenshot-card").all())
        if box is not None
    ]
    left = min(box["x"] for box in boxes)
    top = min(box["y"] for box in boxes)
    right = max(box["x"] + box["width"] for box in boxes)
    bottom = max(box["y"] + box["height"] for box in boxes)
    return {"x": left, "y": top, "width": right - left, "height": bottom - top}


def export_screenshot_images(findings: list[Finding], directory: Path) -> int:
    """Render each finding's captured screenshot card(s) to PNG(s) under ``directory/images``.

    Each card gets its own image (``{finding_id}.png`` for a single card, or
    ``{finding_id}-1.png``, ``{finding_id}-2.png``, ... when a finding captured
    more than one card) instead of stacking every card for a finding into one
    tall image. Findings with no captured screenshot evidence are skipped.
    Returns the number of images written. Prints a warning and writes nothing
    if Playwright (or its browser) is not installed, rather than failing the
    report run.
    """
    if not PLAYWRIGHT_AVAILABLE:
        print_warning(_INSTALL_HINT)
        return 0

    pending = [
        (finding.id, pages)
        for finding in findings
        if (pages := screenshot_card_image_pages(finding))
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
                for finding_id, pages in pending:
                    multi = len(pages) > 1
                    for index, content in enumerate(pages, start=1):
                        page.set_content(content)
                        bounds = _capture_bounds(page)
                        # Resize the viewport so the full card is painted before the
                        # clip screenshot; page.screenshot(clip=...) does not grow the
                        # viewport itself, and content taller than the default 720px
                        # viewport would otherwise be cut off at the bottom.
                        page.set_viewport_size({
                            "width": math.ceil(bounds["x"] + bounds["width"]),
                            "height": math.ceil(bounds["y"] + bounds["height"]),
                        })
                        name = f"{finding_id}-{index}.png" if multi else f"{finding_id}.png"
                        page.screenshot(path=str(images_dir / name), clip=bounds)
                        written += 1
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 - best-effort optional export
        print_warning(f"Screenshot image export failed: {exc}. {_INSTALL_HINT}")
    return written
