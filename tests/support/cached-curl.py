#!/usr/bin/env python3
"""Cache test GETs locally. Only pinned Zig archives can be shared across CI runs."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit


def cache_request(arguments):
    """Extract the destination from Corgi's single-GET invocations."""
    forwarded = []
    output = None
    urls = 0
    arguments = iter(arguments)
    for argument in arguments:
        if argument in ("-o", "--output"):
            if output is not None:
                return None
            output = next(arguments, None)
            if output is None:
                return None
        elif argument in (
            "--proto", "--proto-redir", "--connect-timeout", "--max-time", "--max-filesize"
        ):
            value = next(arguments, None)
            if value is None:
                return None
            forwarded.extend((argument, value))
        else:
            if argument.startswith(("https://", "http://")):
                urls += 1
            elif argument not in ("-q", "-sSfL", "--silent", "--show-error", "--fail", "--location"):
                return None
            forwarded.append(argument)
    # Error and redirect bodies must not become cached artifacts.
    if urls != 1 or not ("-sSfL" in forwarded or {"--fail", "--location"}.issubset(forwarded)):
        return None
    return forwarded, output


def zig_pin(arguments):
    # Bootstrap and fixtures rotate mirrors independently. Only share the
    # archive whose version and host match the checkout's pin.
    url = next(arg for arg in arguments if arg.startswith(("https://", "http://")))
    filename = Path(urlsplit(url).path).name
    if not filename.startswith("zig-aarch64-macos-"):
        return None
    source = (Path(__file__).resolve().parents[2] / "src/zig.rs").read_text()
    version = re.search(r'pub const VERSION: &str = "([^"]+)"', source)
    pin = re.search(r'platform: "aarch64-macos",\s*sha256: "([a-f0-9]{64})"', source)
    if version and pin and filename == f"zig-aarch64-macos-{version[1]}.tar.xz":
        return pin[1]
    return None


def sha256(path):
    with open(path, "rb") as archive:
        return hashlib.file_digest(archive, "sha256").hexdigest()


def main(arguments):
    request = cache_request(arguments)
    if request is None:
        return subprocess.call(["curl", "-q", *arguments])
    forwarded, output = request
    key = hashlib.sha256(json.dumps(forwarded).encode()).hexdigest()
    cache = Path(os.environ.get(
        "CORGI_CURL_CACHE", Path(__file__).resolve().parents[2] / "target" / "curl-cache"
    )).resolve()
    pin = zig_pin(forwarded) if "CORGI_TEST_ZIG_CACHE" in os.environ else None
    if pin:
        cache = Path(os.environ["CORGI_TEST_ZIG_CACHE"])
        key = pin
    cache.mkdir(parents=True, exist_ok=True)
    artifact = cache / key
    # Lock files persist: unlinking them can create multiple locks for one key.
    with open(cache / (key + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not artifact.is_file() or (pin and sha256(artifact) != pin):
            descriptor, temporary = tempfile.mkstemp(prefix=key + ".", suffix=".tmp", dir=cache)
            os.close(descriptor)
            try:
                # Ignore curlrc so test requests are defined by their arguments.
                status = subprocess.call(["curl", "-q", *forwarded, "--output", temporary])
                if status:
                    return status
                if pin and sha256(temporary) != pin:
                    print("cached-curl: Zig checksum mismatch", file=sys.stderr)
                    return 1
                os.replace(temporary, artifact)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
    try:
        with artifact.open("rb") as source:
            if output is None or output == "-":
                shutil.copyfileobj(source, sys.stdout.buffer)
                sys.stdout.buffer.flush()
            else:
                with open(output, "wb") as destination:
                    shutil.copyfileobj(source, destination)
    except OSError as error:
        print(f"cached-curl: {error}", file=sys.stderr)
        return 23  # curl's write-error status
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
