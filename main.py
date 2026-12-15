
# main.py
# WORK_AREA PRIVATE READER v1.0

import os
import hmac
import hashlib
import base64
import json
import urllib.request
import urllib.error

from urllib.parse import quote
from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    Header,
    Query
)

app = FastAPI(
    title="WORK_AREA Private Reader",
    version="1.1",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

# GitHub repository configuration
OWNER = "INNOVATIONAL-ARTIFICIAL-INTELLIGENCE"
REPO = "WORK_AREA"
BRANCH = "main"

GITHUB_API = (
    f"https://api.github.com/repos/{OWNER}/{REPO}"
)

RAW_BASE = (
    f"https://raw.githubusercontent.com/"
    f"{OWNER}/{REPO}/refs/heads/{BRANCH}/"
)

# Security and size limits
API_TOKEN = os.environ.get("READER_API_TOKEN", "")
MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_CHUNK_SIZE = 2048


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

def verify_token(
    authorization: str = Header(default="")
):
    if not API_TOKEN:
        raise HTTPException(
            503,
            "Server API token not configured"
        )

    expected = "Bearer " + API_TOKEN

    if not hmac.compare_digest(
        authorization,
        expected
    ):
        raise HTTPException(
            401,
            "Invalid API token"
        )


# --------------------------------------------------
# FILE VALIDATION
# --------------------------------------------------

def validate_filename(filename: str):

    if (
        not filename
        or "\\" in filename
        or filename.startswith("/")
        or "\x00" in filename
    ):
        raise HTTPException(
            400,
            "Invalid filename"
        )

    parts = filename.split("/")

    if any(part in ("", ".", "..") for part in parts):
        raise HTTPException(
            400,
            "Invalid file path"
        )

    return filename


# --------------------------------------------------
# GITHUB HTTP REQUEST
# --------------------------------------------------

def github_get(url: str, limit: int):

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "WORK-AREA-Private-Reader/1.1",
            "Accept": "application/vnd.github+json"
        }
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=30
        ) as response:

            if response.status != 200:
                raise HTTPException(
                    502,
                    "GitHub returned an unexpected status"
                )

            data = response.read(limit + 1)

        if len(data) > limit:
            raise HTTPException(
                413,
                "Response exceeds allowed size"
            )

        return data

    except urllib.error.HTTPError as e:

        if e.code == 404:
            raise HTTPException(
                404,
                "GitHub resource not found"
            )

        raise HTTPException(
            502,
            f"GitHub HTTP error: {e.code}"
        )

    except urllib.error.URLError:
        raise HTTPException(
            502,
            "Cannot connect to GitHub"
        )


# --------------------------------------------------
# GET REPOSITORY FILE LIST
# --------------------------------------------------

def get_repository_files():

    # Get branch information
    branch_url = (
        f"{GITHUB_API}/branches/{BRANCH}"
    )

    branch_data = json.loads(
        github_get(
            branch_url,
            1024 * 1024
        )
    )

    # Get commit SHA
    commit_sha = branch_data["commit"]["sha"]

    # Get commit information
    commit_url = (
        f"{GITHUB_API}/git/commits/{commit_sha}"
    )

    commit_data = json.loads(
        github_get(
            commit_url,
            1024 * 1024
        )
    )

    # Get actual tree SHA
    tree_sha = commit_data["tree"]["sha"]

    # Get complete repository tree
    tree_url = (
        f"{GITHUB_API}/git/trees/{tree_sha}?recursive=1"
    )

    tree_data = json.loads(
        github_get(
            tree_url,
            5 * 1024 * 1024
        )
    )

    if tree_data.get("truncated"):
        raise HTTPException(
            502,
            "GitHub tree response truncated"
        )

    return [
        item["path"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
    ]


# --------------------------------------------------
# FETCH FILE
# --------------------------------------------------

def fetch_file(filename: str):

    filename = validate_filename(filename)

    available_files = get_repository_files()

    if filename not in available_files:
        raise HTTPException(
            404,
            "File not found in WORK_AREA"
        )

    url = (
        RAW_BASE +
        quote(filename, safe="/")
    )

    data = github_get(
        url,
        MAX_FILE_SIZE
    )

    return data


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.get("/")
def home():

    return {
        "service": "WORK_AREA Private Reader",
        "version": "1.1",
        "status": "online",
        "repository": f"{OWNER}/{REPO}"
    }


# --------------------------------------------------
# LIST FILES
# --------------------------------------------------

@app.get("/files")
def list_files(
    _: None = Depends(verify_token)
):

    files = get_repository_files()

    return {
        "repository": f"{OWNER}/{REPO}",
        "branch": BRANCH,
        "total_files": len(files),
        "files": files
    }


# --------------------------------------------------
# FILE METADATA
# --------------------------------------------------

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


# --------------------------------------------------
# DOWNLOAD FILE IN CHUNKS
# --------------------------------------------------

@app.get("/chunk/{filename:path}")
def get_chunk(
    filename: str,
    offset: int = Query(ge=0),
    length: int = Query(
        default=2048,
        ge=1,
        le=MAX_CHUNK_SIZE
    ),
    _: None = Depends(verify_token)
):

    data = fetch_file(filename)

    if offset >= len(data):
        raise HTTPException(
            416,
            "Offset outside file"
        )

    chunk = data[offset:offset + length]

    return {
        "filename": filename,
        "offset": offset,
        "length": len(chunk),
        "total_bytes": len(data),
        "chunk_sha256": hashlib.sha256(
            chunk
        ).hexdigest(),
        "data_base64": base64.b64encode(
            chunk
        ).decode("ascii")
    }
