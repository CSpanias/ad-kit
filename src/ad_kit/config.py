"""
AD-Kit configuration.
"""

import os
from pathlib import Path

# Where uv installs tool entrypoints. The default mirrors ``uv tool``'s POSIX
# location; users can override it with UV_TOOL_BIN_DIR.
INSTALL_DIR = Path(
    os.environ.get("UV_TOOL_BIN_DIR") or (Path.home() / ".local" / "bin")
).expanduser()