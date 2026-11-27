"""Lightweight local HTTP server for the ShipGuard interactive Web UI."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import webbrowser

from .autofix import apply_safe_fixes
from .scanner import format_markdown_report, scan_directory, scan_uploaded_files

UI_HTML_PATH = Path(__file__).with_name("ui.html")


def create_handler(default_path: Path | None = None):
    ui_bytes = UI_HTML_PATH.read_bytes()

    class ShipGuardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/index.html"):
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(ui_bytes)))
                self.end_headers()
                self.wfile.write(ui_bytes)
                return

            if self.path == "/api/presets":
                self._send_json(
                    HTTPStatus.OK,
                    {"default_path": str(default_path) if default_path else ""},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._read_json()

                if self.path == "/api/scan-files":
                    report = scan_uploaded_files(
                        folder_name=str(body.get("folderName") or "project"),
                        files=body.get("files") or [],
                    )
                    self._send_json(HTTPStatus.OK, report.to_dict())
                    return

                if self.path == "/api/export":
                    if body.get("files"):
                        report = scan_uploaded_files(
                            folder_name=str(body.get("folderName") or "project"),
                            files=body.get("files") or [],
                        )
                    else:
                        raw_path = body.get("path") or (str(default_path) if default_path else "")
                        if not raw_path:
                            raise ValueError("Specify a folder path or drop a project folder first.")
                        report = scan_directory(Path(raw_path).resolve())
                    self._send_json(HTTPStatus.OK, {"markdown": format_markdown_report(report)})
                    return

                raw_path = body.get("path") or (str(default_path) if default_path else "")
                if not raw_path:
                    raise ValueError("Please enter a valid folder path.")
                target = Path(raw_path).resolve()

                if self.path == "/api/scan":
                    report = scan_directory(target)
                    self._send_json(HTTPStatus.OK, report.to_dict())
                    return
                if self.path == "/api/fix":
                    actions = apply_safe_fixes(target)
                    report = scan_directory(target)
                    self._send_json(HTTPStatus.OK, {"actions": actions, "report": report.to_dict()})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except Exception as exc:  # noqa: BLE001
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return ShipGuardHandler


def start_ui_server(
    target: str | Path | None = None,
    port: int = 4310,
    open_browser: bool = True,
) -> None:
    """Run the local ShipGuard Web UI server until interrupted."""
    default_path = Path(target).resolve() if target else None

    server = ThreadingHTTPServer(("127.0.0.1", port), create_handler(default_path))
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"
    print(f"ShipGuard Web UI running at {url}")
    print("Press Ctrl+C to stop.")

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ShipGuard UI server.")
    finally:
        server.server_close()
