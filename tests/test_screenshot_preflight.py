import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from ad_kit import cli
from ad_kit.reporting import screenshots


def test_capture_bounds_round_outward_to_preserve_fractional_borders():
    boxes = [
        {"x": 0.25, "y": 16.25, "width": 574.03125, "height": 489.5},
        {"x": 1.0, "y": 18.0, "width": 100.0, "height": 20.0},
    ]
    locators = [SimpleNamespace(bounding_box=lambda box=box: box) for box in boxes]
    page = SimpleNamespace(locator=lambda _selector: SimpleNamespace(all=lambda: locators))

    assert screenshots._capture_bounds(page) == {
        "x": 0, "y": 16, "width": 575, "height": 490,
    }


@pytest.mark.parametrize("args", [
    ["check", "--screenshot-images", "ldap"],
    ["check", "ldap", "--screenshot-images"],
])
def test_screenshot_dependency_decline_stops_before_checks(monkeypatch, args):
    monkeypatch.setattr(screenshots, "_missing_prerequisites", lambda: (True, True))
    monkeypatch.setattr(cli, "check_preflight", lambda *_args: pytest.fail("checks started"))
    monkeypatch.setattr(screenshots, "_install_prerequisite", lambda *_args: pytest.fail("installed"))
    result = CliRunner().invoke(cli.app, args, input="n\n")
    assert result.exit_code != 0
    assert "Assessment cancelled" in result.output


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ([(False, False)], []),
        ([(True, True), (False, True), (False, False)], ["Playwright", "Playwright Chromium"]),
        ([(False, True), (False, False)], ["Playwright Chromium"]),
    ],
)
def test_preflight_installs_only_missing_dependencies(monkeypatch, states, expected):
    checks = iter(states)
    calls = []
    monkeypatch.setattr(screenshots, "_missing_prerequisites", lambda: next(checks))
    monkeypatch.setattr(screenshots.typer, "confirm", lambda *_args, **kwargs: kwargs["default"])
    monkeypatch.setattr(
        screenshots, "_install_prerequisite", lambda command, label: calls.append((command, label))
    )
    assert screenshots.prepare_screenshot_images()
    assert [label for _, label in calls] == expected
    if "Playwright" in expected:
        assert calls[0][0] == [
            "uv", "pip", "install", "--python", sys.executable, "playwright>=1.47.0"
        ]
    if "Playwright Chromium" in expected:
        assert calls[-1][0] == [sys.executable, "-m", "playwright", "install", "chromium"]


def test_failed_installation_stops_before_assessment(monkeypatch):
    monkeypatch.setattr(screenshots, "_missing_prerequisites", lambda: (True, True))
    monkeypatch.setattr(
        screenshots.subprocess, "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1, stderr="network error", stdout=""),
    )
    monkeypatch.setattr(cli, "check_preflight", lambda *_args: pytest.fail("checks started"))
    result = CliRunner().invoke(cli.app, ["check", "ldap", "--screenshot-images"], input="\n")
    assert result.exit_code != 0
    assert "network error" in result.output


def test_missing_uv_is_reported(monkeypatch):
    monkeypatch.setattr(
        screenshots.subprocess, "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(FileNotFoundError("uv missing")),
    )
    with pytest.raises(RuntimeError, match="uv missing"):
        screenshots._install_prerequisite(["uv"], "Playwright")


def test_installed_dependencies_allow_assessment(monkeypatch):
    calls = []
    monkeypatch.setattr(screenshots, "_missing_prerequisites", lambda: (False, False))
    monkeypatch.setattr(cli, "check_preflight", lambda *_args: calls.append("preflight"))
    monkeypatch.setattr(cli, "confirm_check_impact", lambda *_args: True)
    monkeypatch.setattr(
        cli.check, "run_selected_checks",
        lambda *_args, **kwargs: calls.append(kwargs["export_images"]) or True,
    )
    result = CliRunner().invoke(cli.app, ["check", "ldap", "--screenshot-images"], input="n\n")
    assert result.exit_code == 0, result.output
    assert calls == ["preflight", True]
