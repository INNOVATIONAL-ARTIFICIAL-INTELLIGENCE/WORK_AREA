
# main.py
# WORK_AREA PRIVATE READER
# VERSION 3.0 - ENCRYPTED DATA ONLY

import os
import re
import json
import hmac
import base64
import hashlib
import urllib.request
import urllib.error

from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Depends, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

OWNER = "INNOVATIONAL-ARTIFICIAL-INTELLIGENCE"
REPO = "WORK_AREA"
BRANCH = "main"

API_TOKEN = os.environ.get("READER_API_TOKEN", "")
GITHUB_API = f"https://api.github.com/repos/{OWNER}/{REPO}"

MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_CHUNK_SIZE = 2048

app = FastAPI(
    title="WORK_AREA Encrypted Reader",
    version="3.0",
    openapi_url="/openapi.json"
)

bearer = HTTPBearer()


def authenticate(
    credentials: HTTPAuthorizationCredentials = Depends(bearer)
):
    if not API_TOKEN:
        raise HTTPException(503, "API token not configured")

    if not hmac.compare_digest(
        credentials.credentials, API_TOKEN
    ):
        raise HTTPException(401, "Invalid API token")


def validate_filename(filename):
    if (
        not filename
        or filename.startswith("/")
        or "\\" in filename
        or "\x00" in filename
        or any(p in ("", ".", "..") for p in filename.split("/"))
    ):
        raise HTTPException(400, "Invalid filename")

    return filename


def request_bytes(url, limit, github_api=False):
    headers = {"User-Agent": "WORK_AREA-Reader/3.0"}

    if github_api:
        headers["Accept"] = "application/vnd.github+json"

    req = urllib.request.Request(url, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            data = response.read(limit + 1)

        if len(data) > limit:
            raise HTTPException(413, "File too large")

        return data

    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise HTTPException(404, "GitHub file not found")
        raise HTTPException(502, f"GitHub HTTP error: {e.code}")

    except urllib.error.URLError:
        raise HTTPException(502, "GitHub connection failed")


def github_json(url):
    try:
        return json.loads(
            request_bytes(url, 10 * 1024 * 1024, True)
        )
    except (ValueError, KeyError, TypeError):
        raise HTTPException(502, "Invalid GitHub response")


def current_commit():
    data = github_json(
        f"{GITHUB_API}/branches/{BRANCH}"
    )
    return data["commit"]["sha"]


def fetch_file(filename, commit):
    validate_filename(filename)

    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise HTTPException(400, "Invalid commit SHA")

    url = (
        "https://raw.githubusercontent.com/"
        f"{OWNER}/{REPO}/{commit}/"
        f"{quote(filename, safe='/')}"
    )

    return request_bytes(url, MAX_FILE_SIZE)


@app.get("/")
def home():
    return {
        "service": "WORK_AREA Encrypted Reader",
        "version": "3.0",
        "status": "online",
        "decryption": False
    }


@app.get("/files")
def files(_: None = Depends(authenticate)):
    commit = current_commit()

    data = github_json(
        f"{GITHUB_API}/git/trees/{commit}?recursive=1"
    )

    if data.get("truncated"):
        raise HTTPException(502, "Repository tree truncated")

    names = [
        item["path"]
        for item in data.get("tree", [])
        if item.get("type") == "blob"
    ]

    return {
        "repository": f"{OWNER}/{REPO}",
        "commit": commit,
        "total_files": len(names),
        "files": names
    }


@app.get("/meta/{filename:path}")
def metadata(
    filename: str,
    _: None = Depends(authenticate)
):
    commit = current_commit()
    data = fetch_file(filename, commit)

    return {
        "filename": filename,
        "commit": commit,
        "total_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "chunk_size": MAX_CHUNK_SIZE,
        "total_chunks": (
            len(data) + MAX_CHUNK_SIZE - 1
        ) // MAX_CHUNK_SIZE
    }


@app.get("/chunk/{filename:path}")
def chunk(
    filename: str,
    commit: str,
    offset: int = Query(ge=0),
    length: int = Query(default=2048, ge=1, le=MAX_CHUNK_SIZE),
    _: None = Depends(authenticate)
):
    data = fetch_file(filename, commit)

    if offset >= len(data):
        raise HTTPException(416, "Offset outside file")

    part = data[offset:offset + length]

    return {
        "filename": filename,
        "commit": commit,
        "offset": offset,
        "length": len(part),
        "total_bytes": len(data),
        "chunk_sha256": hashlib.sha256(part).hexdigest(),
        "data_base64": base64.b64encode(part).decode("ascii")
    }
