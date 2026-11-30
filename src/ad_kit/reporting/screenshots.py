"""Rasterize per-finding screenshot evidence ("ss evidence") into PNG images.

This is an optional feature built on Playwright, so pentest screenshot evidence
can be exported as real image files instead of copy/pasted from the HTML report.
"""

import importlib
import math
import subprocess
import sys
from pathlib import Path

import typer

from ad_kit.core.console import print_success, print_warning
from ad_kit.core.finding import Finding
from ad_kit.core.util import progress
from ad_kit.reporting.html import screenshot_card_image_pages

_INSTALL_HINT = (
    "Screenshot image export needs the optional 'playwright' dependency and its "
    "Chromium browser. Install both with: "
    "pip install ad-kit[images] && playwright install chromium"
)


def _missing_prerequisites() -> tuple[bool, bool]:
    """Return whether the Playwright package and Chromium are missing."""
    importlib.invalidate_caches()
    try:
        from playwright.sync_api import Error, sync_playwright
    except ModuleNotFoundError as exc:
        if exc.name == "playwright":
            return True, True
        raise RuntimeError(f"Unable to import Playwright: {exc}") from exc
    except ImportError as exc:
        raise RuntimeError(f"Unable to import Playwright: {exc}") from exc

    try:
        with sync_playwright() as playwright:
            if not Path(playwright.chromium.executable_path).is_file():
                return False, True
            browser = playwright.chromium.launch()
            browser.close()
            return False, False
    except (Error, OSError) as exc:
        raise RuntimeError(f"Playwright Chromium is not usable: {exc}") from exc


def _install_prerequisite(command: list[str], label: str) -> None:
    try:
        with progress(f"Installing {label}..."):
            result = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"Could not install {label}: {exc}") from exc
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"Could not install {label}: {detail}")


def prepare_screenshot_images() -> bool:
    """Ensure image dependencies are installed before assessment checks run."""
    missing_package, missing_browser = _missing_prerequisites()
    if not missing_package and not missing_browser:
        return True

    print_warning("Screenshot images require Playwright and its Chromium browser.")
    if not typer.confirm("Install missing screenshot dependencies now using uv?", default=True):
        print_warning("Assessment cancelled; screenshot dependencies were not installed.")
        return False

    if missing_package:
        _install_prerequisite(
            ["uv", "pip", "install", "--python", sys.executable, "playwright>=1.47.0"],
            "Playwright",
        )
        missing_package, missing_browser = _missing_prerequisites()
        if missing_package:
            raise RuntimeError("Playwright is still unavailable after installation.")
    if missing_browser:
        _install_prerequisite(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            "Playwright Chromium",
        )
    if any(_missing_prerequisites()):
        raise RuntimeError("Screenshot dependencies are still unavailable after installation.")
    print_success("Screenshot dependencies are ready.")
    return True


def _capture_bounds(page: object) -> dict[str, int]:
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
    left = math.floor(min(box["x"] for box in boxes))
    top = math.floor(min(box["y"] for box in boxes))
    right = math.ceil(max(box["x"] + box["width"] for box in boxes))
    bottom = math.ceil(max(box["y"] + box["height"] for box in boxes))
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
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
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
