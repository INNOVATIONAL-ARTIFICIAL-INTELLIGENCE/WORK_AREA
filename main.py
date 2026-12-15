
# main.py
# WORK_AREA PRIVATE READER v1.0

import os
import hmac
import hashlib
import base64
import urllib.request
import urllib.error

from pathlib import PurePosixPath
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Depends, Header, Query

app = FastAPI(
    title="WORK_AREA Private Reader",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

OWNER = "INNOVATIONAL-ARTIFICIAL-INTELLIGENCE"
REPO = "WORK_AREA"
BRANCH = "main"

API_TOKEN = os.environ.get("READER_API_TOKEN", "")
MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_CHUNK_SIZE = 2048

GITHUB_API = (
    f"https://api.github.com/repos/{OWNER}/{REPO}"
)

RAW_BASE = (
    f"https://raw.githubusercontent.com/"
    f"{OWNER}/{REPO}/refs/heads/{BRANCH}/"
)


def verify_token(authorization: str = Header(default="")):
    if not API_TOKEN:
        raise HTTPException(503, "Server token not configured")

    expected = "Bearer " + API_TOKEN

    if not hmac.compare_digest(authorization, expected):
        raise HTTPException(401, "Invalid API token")


def validate_filename(filename: str):
    path = PurePosixPath(filename)

    if (
        not filename
        or path.is_absolute()
        or "\\" in filename
        or any(part in ("", ".", "..") for part in filename.split("/"))
    ):
        raise HTTPException(400, "Invalid filename")

    return filename


def github_get(url: str, limit: int):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "WORK-AREA-Private-Reader/1.0",
            "Accept": "application/vnd.github+json"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(limit + 1)

        if len(data) > limit:
            raise HTTPException(413, "Response too large")

        return data

    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise HTTPException(404, "GitHub resource not found")
        raise HTTPException(502, f"GitHub HTTP error: {e.code}")

    except urllib.error.URLError:
        raise HTTPException(502, "Cannot connect to GitHub")


def get_repository_files():
    url = f"{GITHUB_API}/git/trees/{BRANCH}?recursive=1"

    import json
    data = json.loads(github_get(url, 5 * 1024 * 1024))

    if data.get("truncated"):
        raise HTTPException(502, "GitHub tree response truncated")

    return [
        item["path"]
        for item in data.get("tree", [])
        if item.get("type") == "blob"
    ]


def fetch_file(filename: str):
    filename = validate_filename(filename)

    # Confirm that the file belongs to this repository.
    if filename not in get_repository_files():
        raise HTTPException(404, "File not found in WORK_AREA")

    url = RAW_BASE + quote(filename, safe="/")

    data = github_get(url, MAX_FILE_SIZE)

    return data


@app.get("/")
def home():
    return {
        "service": "WORK_AREA Private Reader",
        "version": "1.0",
        "status": "online"
    }


@app.get("/files")
def list_files(_: None = Depends(verify_token)):
    return {
        "repository": f"{OWNER}/{REPO}",
        "branch": BRANCH,
        "files": get_repository_files()
    }


@app.get("/meta/{filename:path}")
def metadata(
    filename: str,
    _: None = Depends(verify_token)
):
    data = fetch_file(filename)

    return {
        "filename": filename,
        "total_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "chunk_size": MAX_CHUNK_SIZE,
        "total_chunks": (
            len(data) + MAX_CHUNK_SIZE - 1
        ) // MAX_CHUNK_SIZE
    }


@app.get("/chunk/{filename:path}")
def get_chunk(
    filename: str,
    offset: int = Query(ge=0),
    length: int = Query(default=2048, ge=1, le=MAX_CHUNK_SIZE),
    _: None = Depends(verify_token)
):
    data = fetch_file(filename)

    if offset >= len(data):
        raise HTTPException(416, "Offset outside file")

    chunk = data[offset:offset + length]

    return {
        "filename": filename,
        "offset": offset,
        "length": len(chunk),
        "total_bytes": len(data),
        "chunk_sha256": hashlib.sha256(chunk).hexdigest(),
        "data_base64": base64.b64encode(chunk).decode("ascii")
    }
