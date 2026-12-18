import typer

from ad_kit.core.checks import validate_credentials
from ad_kit.core.console import console, print_error, print_success
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.util import progress, require_session, save_session

_batch = False
_preset_std: str | None = None
_preset_da: tuple[str, str] | None = None


def start_batch(
    std_pass: str | None, da: tuple[str, str] | None
) -> None:
    """Reuse credentials gathered up front and never prompt again."""
    global _batch, _preset_std, _preset_da
    _batch, _preset_std, _preset_da = True, std_pass, da


def end_batch() -> None:
    global _batch, _preset_std, _preset_da
    _batch, _preset_std, _preset_da = False, None, None


def domain_admin_available() -> bool | None:
    """Return whether DA credentials can be used; None outside batch mode."""
    return (_preset_da is not None) if _batch else None


def standard_user_available() -> bool | None:
    """Return whether Standard User credentials can be used; None outside batch mode."""
    return (_preset_std is not None) if _batch else None


def authenticate_standard_user(*, trailing_blank: bool = True) -> str:
    """
    Prompt for and validate Standard User credentials.

    The user is prompted to enter the password for the Standard User account 
    stored in the assessment session. Authentication is validated against the
    target domain before authenticated checks are executed.

    Returns:
        The validated Standard User password.

    Raises:
        RuntimeError:
            If authentication cannot be completed.
    """

    if _batch:
        if _preset_std is None:
            raise CheckExecutionError(
                "credentials", [], None, "Standard User password was not provided."
            )
        return _preset_std

    session_data = require_session()

    while True:

        std_pass = typer.prompt(
            "Enter the Standard User password",
            hide_input=True,
        )

        console.print()

        with progress("Validating credentials..."):

            status = validate_credentials(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
            )

        if status == "valid":
            print_success("Authentication succeeded.")
            if trailing_blank:
                console.print()
            return std_pass

        if status == "locked":
            print_error("Account is locked out.")

        elif status == "invalid":
            print_error("Invalid credentials.")

        else:
            print_error("Unable to validate credentials.")

        console.print()
        retry = typer.confirm(
            "Try again?",
            default=True,
        )
        console.print()
        if not retry:
            raise RuntimeError("Authentication cancelled.")

def authenticate_domain_admin() -> tuple[str, str]:
    """
    Prompt for and validate Domain Administrator (DA) credentials.

    The user is prompted to provide credentials for a DA account. 
    Authentication is validated against the target domain before the 
    credentials are returned to the caller.

    Returns:
        Tuple containing:

        - Domain Administrator username
        - Domain Administrator password

    Raises:
        RuntimeError:
            If authentication cannot be completed.
    """

    if _batch:
        if _preset_da is None:
            raise CheckExecutionError(
                "credentials", [], None,
                "Domain Administrator credentials were not provided.",
            )
        return _preset_da

    session_data = require_session()
    da_user = session_data.get("domain_admin", "")
    if not da_user:
        da_user = typer.prompt("Domain Administrator Username")

    while True:

        da_pass = typer.prompt("Domain Administrator Password", hide_input=True)

        console.print()

        with progress("Validating credentials..."):

            status = validate_credentials(
                session_data["dc_ip"],
                da_user,
                da_pass,
            )

        if status == "valid":

            if session_data.get("domain_admin") != da_user:
                session_data["domain_admin"] = da_user
                save_session(session_data)
            print_success("Authentication succeeded.")
            console.print()

            return da_user, da_pass

        if status == "locked":

            print_error("Account is locked out.")

        elif status == "invalid":

            print_error("Invalid credentials.")

        else:

            print_error("Unable to validate credentials.")

        console.print()
        retry = typer.confirm("Try again?", default=True)
        console.print()
        if not retry:
            raise RuntimeError("Authentication cancelled.")
        da_user = typer.prompt("Domain Administrator Username", default=da_user)
