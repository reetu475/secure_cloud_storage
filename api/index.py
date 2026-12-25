import os
import sys
import traceback

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from app import app  # noqa: E402,F401
except Exception as exc:
    _err_summary = f"{type(exc).__name__}: {exc}\n\n" + "".join(
        traceback.format_tb(exc.__traceback__)
    )

    def app(environ, start_response):
        body = (
            "VaultChain failed to start on Vercel.\n\n" + _err_summary
        ).encode("utf-8", errors="replace")
        start_response(
            "500 Internal Server Error",
            [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [body]
