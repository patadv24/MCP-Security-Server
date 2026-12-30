import logging
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
LOG_FILENAME = "security_mcp.log"


def get_log_file() -> Path:
    """Resolve the log file path without depending on the caller's cwd."""
    custom_dir = os.getenv("SECURITY_MCP_LOG_DIR")
    log_dir = Path(custom_dir) if custom_dir else DEFAULT_LOG_DIR
    return log_dir / LOG_FILENAME


def configure_logging() -> None:
    """Configure file logging for the Security MCP Server safely."""
    package_logger = logging.getLogger("src.security_mcp")
    package_logger.setLevel(logging.INFO)

    if any(
        getattr(handler, "_security_mcp_handler", False)
        for handler in package_logger.handlers
    ):
        return

    log_file = get_log_file()

    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = logging.FileHandler(
            log_file,
            encoding="utf-8",
        )
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
            )
        )
    except OSError:
        # Never write logs to stdout because MCP STDIO transport owns stdout.
        handler = logging.NullHandler()

    handler._security_mcp_handler = True  # type: ignore[attr-defined]
    package_logger.addHandler(handler)
    package_logger.propagate = False
