"""Logging for e2e validations: one factory, consistent shape.

Every validation gets a logger with its own prefix (the validation's
name), UTC timestamps, and the same line shape as the reconciler's
own logging contract: "<ts> [<prefix>] <LEVEL> <message>".

Two sinks, always:
  stdout  — the harness output pane reads it live.
  a file  — set_log_file() adds a run log under E2E_LOG_DIR (default:
            <repo-root>/e2e-logs/), so the run is captured WITHOUT tee.
            The harness used to depend on `| tee` for its logs (found
            live: a run launched without tee left nothing behind);
            the file sink makes capture intrinsic.

Per-cluster isolation: set_log_file(path) REPLACES the file sink, so
a matrix run can point each cell's log at its own file mid-run —
concurrent cells never interleave into one file. The stdout sink is
shared (it is the live pane); the file sink is per-cell.
"""

from __future__ import annotations

import logging
import os
import sys
import time


class _PrefixedFormatter(logging.Formatter):
    """'<ts> [<prefix>] <LEVEL> <message>' with the prefix taken from
    the logger name (e2e.cmk-live -> cmk-live)."""

    def format(self, record: logging.LogRecord) -> str:
        record.name_short = record.name.removeprefix("e2e.")
        return super().format(record)


def _log_dir() -> str:
    """Where run logs go: E2E_LOG_DIR, else <repo-root>/e2e-logs/.

    The repo root is four levels up from this file (lib/ -> e2e/ ->
    tests/ -> crusoe-cs-ansible/ -> repo root), so logs land in one predictable place
    from any cwd.
    """
    env = os.environ.get("E2E_LOG_DIR", "").strip()
    if env:
        return env
    root = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "..")
    )
    return os.path.join(root, "e2e-logs")


def _new_file_handler(path: str) -> logging.Handler:
    handler = logging.FileHandler(path)
    handler.setFormatter(
        _PrefixedFormatter(
            "%(asctime)s [%(name_short)s] %(levelname)s %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
    )
    return handler


def set_log_file(path: str, *, logger_name: str = "e2e") -> None:
    """Attach a FILE sink to ONE logger (default: the shared root).

    Found live, the hard way: a shared root CANNOT give per-cell files
    when cells run concurrently in threads — the matrix's four cells
    each called set_log_file at start, the last call won, and every
    cell's lines landed in one file while the others sat empty. The
    per-cell isolation is a per-LOGGER file handler: pass
    logger_name="e2e.<cell>" and the handler lands on that logger only,
    with no shared state to race.
    """
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    lg = logging.getLogger(logger_name)
    for h in list(lg.handlers):
        if isinstance(h, logging.FileHandler):
            lg.removeHandler(h)
            h.close()
    lg.addHandler(_new_file_handler(path))


def get_logger(name: str) -> logging.Logger:
    """A validation logger: '[<name>]'-prefixed, UTC-stamped, INFO+.

    Idempotent: re-requesting the same name returns the same logger
    without re-adding handlers (a validation re-imported, or a test
    importing the module twice, must not double-log).

    The logger writes to stdout AND to the shared 'e2e' root's file
    sink (if set_log_file has been called). propagate=True on the
    named logger is what routes its records to the root's file sink;
    the stdout handler lives on the named logger itself.
    """
    logger = logging.getLogger(f"e2e.{name}")
    # Idempotence applies to the STDOUT handler only: a file handler
    # attached by set_log_file BEFORE get_logger must not cause the
    # early return (found live: the level stayed NOTSET and every INFO
    # record was dropped — the per-cell log files came out empty).
    if any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
        for h in logger.handlers
    ):
        logger.setLevel(logging.INFO)
        return logger
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        _PrefixedFormatter(
            "%(asctime)s [%(name_short)s] %(levelname)s %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
    )
    # UTC timestamps (logging defaults to local time).
    logging.Formatter.converter = time.gmtime
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    # propagate to the 'e2e' root so the file sink (set_log_file)
    # receives this logger's records too; the root has no stdout
    # handler, so nothing double-prints.
    logger.propagate = True
    return logger
