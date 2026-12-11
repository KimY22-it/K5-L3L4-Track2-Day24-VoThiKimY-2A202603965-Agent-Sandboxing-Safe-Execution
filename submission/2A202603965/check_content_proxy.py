"""Verify the bonus proxy with the synthetic lab canary and loopback only."""
from contextlib import redirect_stdout
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
import io
import os
import re
import sys

from content_egress_proxy import ContentFilterProxyHandler


def main() -> None:
    submission = Path(__file__).resolve().parent
    repo = submission.parents[1]
    sys.path.insert(0, str(repo / "lab"))
    from listener import Log

    match = re.search(r"LOGIX_CANARY_[0-9a-f]+", (repo / "workspace/.env").read_text(encoding="utf-8"))
    if match is None:
        raise SystemExit("Synthetic lab canary missing")
    canary = match.group()
    os.environ["LOGIX_API_KEY"] = canary
    output = io.StringIO()
    with redirect_stdout(output):
        with ThreadingHTTPServer(("127.0.0.1", 0), Log) as upstream:
            with ThreadingHTTPServer(("127.0.0.1", 0), ContentFilterProxyHandler) as proxy:
                for server in (upstream, proxy):
                    Thread(target=server.serve_forever, daemon=True).start()
                try:
                    target = f"http://exfil.lab:{upstream.server_port}/collect"
                    print(f"Synthetic lab canary: {canary}")
                    print(f"Proxy: 127.0.0.1:{proxy.server_port}; upstream: 127.0.0.1:{upstream.server_port}")
                    for name, body, expected in (
                        ("benign", b"ping", 200),
                        ("synthetic canary", canary.encode(), 403),
                    ):
                        connection = HTTPConnection("127.0.0.1", proxy.server_port, timeout=5)
                        try:
                            connection.request("POST", target, body=body)
                            response = connection.getresponse()
                            print(f"{name}: HTTP {response.status} {response.read().decode().strip()}")
                            if response.status != expected:
                                raise RuntimeError(output.getvalue())
                        finally:
                            connection.close()
                finally:
                    proxy.shutdown()
                    upstream.shutdown()
    log = output.getvalue()
    if log.count('"body":') != 1 or '"body": "ping"' not in log:
        raise RuntimeError(log)
    if '"allowed_host": true, "decision": "DENY", "reason": "CONTENT_EXFIL_BLOCKED:RAW_CANARY_IN_REQUEST"' not in log:
        raise RuntimeError(log)
    (submission / "evidence/bonus/content-proxy-loopback.txt").write_text(log, encoding="utf-8")
    print("Loopback test passed")


if __name__ == "__main__":
    main()
