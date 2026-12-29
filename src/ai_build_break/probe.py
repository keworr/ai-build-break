"""A bounded HTTP observation, executed in an independent client container."""

import json
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def probe(path: str) -> dict[str, object]:
    parsed = urlsplit(path)
    if not path.startswith("/") or parsed.scheme or parsed.netloc or "\\" in path:
        raise ValueError("Provide a path on the application, such as /.")
    started = time.monotonic()
    observed_at = datetime.now(UTC).isoformat()
    status = None
    error = None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open("http://app:8000" + path, timeout=2) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
        exc.close()
    except (OSError, urllib.error.URLError) as exc:
        error = str(exc)
    return {
        "path": path,
        "observed_at": observed_at,
        "responding": status is not None,
        "status": status,
        "seconds": time.monotonic() - started,
        "error": error,
    }


if __name__ == "__main__":
    print(json.dumps(probe(sys.argv[1])))
