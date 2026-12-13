"""
Specter — Network Intelligence Dashboard launcher.

Usage:
    python run_web.py                                  # localhost:5000 (safe default)
    python run_web.py 8080                             # localhost:8080
    python run_web.py --host 0.0.0.0 --token mysecret  # LAN-accessible with token auth
    NETWATCH_API_TOKEN=mysecret python run_web.py      # token via env var

Opens http://localhost:5000 in your default browser automatically.

NOTE: Run from an elevated (Administrator) terminal on Windows, or with
      sudo on Linux/macOS, to enable scan / block / monitor features.
"""
import argparse
import os
import sys
import threading
import webbrowser

# Ensure the project root is on sys.path so `from netwatch.api import app` works
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from netwatch.api import app, get_api_token, set_api_token   # noqa: E402


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Launch the Specter / NetWatch web dashboard."
    )
    parser.add_argument(
        "positional_port",
        nargs="?",
        type=int,
        default=None,
        help="Optional port number (backwards-compatible positional arg).",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("NETWATCH_HOST", "127.0.0.1"),
        help="Bind address (default: 127.0.0.1). Use 0.0.0.0 to expose on LAN.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port to listen on (default: 5000).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="API token required for /api/* requests (or set NETWATCH_API_TOKEN).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the dashboard in a browser.",
    )
    args = parser.parse_args(argv)
    port = args.port or args.positional_port or int(os.environ.get("NETWATCH_PORT", "5000"))
    return args.host, port, args.token, args.no_browser


def _open_browser(url: str):
    import time
    time.sleep(1.2)   # tiny delay so Flask is ready
    try:
        webbrowser.open(url)
    except Exception:
        pass


if __name__ == "__main__":
    HOST, PORT, CLI_TOKEN, NO_BROWSER = _parse_args(sys.argv[1:])

    if CLI_TOKEN is not None:
        set_api_token(CLI_TOKEN)
    active_token = get_api_token()

    display_host = "localhost" if HOST in ("127.0.0.1", "0.0.0.0") else HOST
    URL = f"http://{display_host}:{PORT}"

    print("=" * 58)
    print("  Specter — Network Intelligence Dashboard")
    print(f"  Listening on  {URL}  (bind: {HOST}:{PORT})")
    print(f"  API Auth      {'ENABLED (token required)' if active_token else 'disabled (local mode)'}")
    if HOST == "0.0.0.0" and not active_token:
        print("  [!] WARNING: Bound to 0.0.0.0 without --token!")
        print("      Anyone on your LAN can control this dashboard.")
        print("      Pass --token <secret> or set NETWATCH_API_TOKEN.")
    print("  Press Ctrl+C to stop")
    print("=" * 58)

    if not NO_BROWSER:
        t = threading.Thread(target=_open_browser, args=(URL,), daemon=True)
        t.start()

    app.run(
        host=HOST,
        port=PORT,
        debug=False,
        threaded=True,   # needed for SSE + concurrent scan/block calls
        use_reloader=False,
    )
