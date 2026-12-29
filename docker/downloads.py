"""Bounded downloads and checksums for locked runtime artifacts."""

import base64
import hashlib
import urllib.request


def checksum(path):
    with path.open("rb") as source:
        return base64.b64encode(hashlib.file_digest(source, "sha512").digest()).decode()


def download(url, path):
    offset = 0
    with path.open("wb") as output:
        while True:
            request = urllib.request.Request(
                url, headers={"Range": f"bytes={offset}-{offset + 1048575}"}
            )
            with urllib.request.urlopen(request, timeout=120) as response:
                if response.status == 206:
                    content_range = response.headers["Content-Range"]
                    bounds, total_text = content_range.split(" ", 1)[1].split("/")
                    start, end = map(int, bounds.split("-"))
                    total = int(total_text)
                    if start != offset or total > 512 * 1024 * 1024 or end - start >= 1048576:
                        raise ValueError("Invalid package download range.")
                    payload = response.read(1048577)
                    if len(payload) != end - start + 1:
                        raise ValueError(
                            f"Package download was truncated at {offset}; "
                            f"expected {end - start + 1} bytes, received {len(payload)}."
                        )
                    output.write(payload)
                    offset += len(payload)
                    if offset == total:
                        return
                elif response.status == 200 and offset == 0:
                    while chunk := response.read(1048576):
                        offset += len(chunk)
                        if offset > 512 * 1024 * 1024:
                            raise ValueError("CLI archive exceeds its size limit.")
                        output.write(chunk)
                    return
                else:
                    raise ValueError("The registry did not honor the requested package range.")
