
# main.py
# WORK_AREA PRIVATE READER
# VERSION 2.0

import os
import hmac
import json
import base64
import hashlib
import urllib.request
import urllib.error

from urllib.parse import quote

from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    Query
)

from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials
)

from pydantic import BaseModel, Field

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# ==================================================
# CONFIGURATION
# ==================================================

OWNER = "INNOVATIONAL-ARTIFICIAL-INTELLIGENCE"
REPO = "WORK_AREA"
BRANCH = "main"

API_TOKEN = os.environ.get("READER_API_TOKEN", "")

GITHUB_API = (
    f"https://api.github.com/repos/{OWNER}/{REPO}"
)

MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_CHUNK_SIZE = 2048
MAX_TEXT_SIZE = 500_000

app = FastAPI(
    title="WORK_AREA Private Reader",
    version="2.0",
    docs_url=None,
    redoc_url=None,
    openapi_url="/openapi.json"
)

bearer = HTTPBearer()


# ==================================================
# AUTHENTICATION
# ==================================================

def verify_token(
    credentials: HTTPAuthorizationCredentials = Depends(bearer)
):
    if not API_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="API token not configured"
        )

    if not hmac.compare_digest(
        credentials.credentials,
        API_TOKEN
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid API token"
        )


# ==================================================
# FILE VALIDATION
# ==================================================

def validate_filename(filename):

    if (
        not filename
        or filename.startswith("/")
        or "\\" in filename
        or "\x00" in filename
        or any(
            part in ("", ".", "..")
            for part in filename.split("/")
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename"
        )

    return filename


# ==================================================
# HTTP REQUEST
# ==================================================

def http_get(url, limit, github_api=False):

    headers = {
        "User-Agent": "WORK_AREA_Private_Reader/2.0"
    }

    if github_api:
        headers["Accept"] = "application/vnd.github+json"

    request = urllib.request.Request(
        url,
        headers=headers
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=30
        ) as response:

            data = response.read(limit + 1)

        if len(data) > limit:
            raise HTTPException(
                status_code=413,
                detail="Response too large"
            )

        return data

    except urllib.error.HTTPError as error:

        if error.code == 404:
            raise HTTPException(
                status_code=404,
                detail="GitHub file not found"
            )

        raise HTTPException(
            status_code=502,
            detail=f"GitHub HTTP error: {error.code}"
        )

    except urllib.error.URLError:
        raise HTTPException(
            status_code=502,
            detail="GitHub connection failed"
        )


def github_json(url, limit=2 * 1024 * 1024):

    try:
        return json.loads(
            http_get(url, limit, github_api=True)
        )

    except (ValueError, KeyError, TypeError):
        raise HTTPException(
            status_code=502,
            detail="Invalid GitHub response"
        )


# ==================================================
# REPOSITORY SNAPSHOT
# ==================================================

def get_repository_snapshot():

    branch_data = github_json(
        f"{GITHUB_API}/branches/{BRANCH}"
    )

    commit_sha = branch_data["commit"]["sha"]

    commit_data = github_json(
        f"{GITHUB_API}/git/commits/{commit_sha}"
    )

    tree_sha = commit_data["tree"]["sha"]

    tree_data = github_json(
        f"{GITHUB_API}/git/trees/{tree_sha}?recursive=1",
        10 * 1024 * 1024
    )

    if tree_data.get("truncated"):
        raise HTTPException(
            status_code=502,
            detail="Repository tree truncated"
        )

    files = [
        item["path"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
    ]

    return commit_sha, files


# ==================================================
# FETCH FILE FROM PINNED COMMIT
# ==================================================

def fetch_file(filename):

    filename = validate_filename(filename)

    commit_sha, files = get_repository_snapshot()

    if filename not in files:
        raise HTTPException(
            status_code=404,
            detail="File not found in WORK_AREA"
        )

    url = (
        f"https://raw.githubusercontent.com/"
        f"{OWNER}/{REPO}/{commit_sha}/"
        f"{quote(filename, safe='/')}"
    )

    data = http_get(url, MAX_FILE_SIZE)

    return data, commit_sha


# ==================================================
# ENCRYPTION KEY
# ==================================================

def create_key(password, salt):

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )

    return kdf.derive(password.encode("utf-8"))


# ==================================================
# AES-256-GCM DECRYPTION
# ==================================================

def decrypt_data(file_data, password):

    try:
        encrypted = base64.b64decode(
            file_data,
            validate=True
        )
    except (ValueError, base64.binascii.Error):
        raise HTTPException(
            status_code=422,
            detail="Invalid Base64 encrypted file"
        )

    if len(encrypted) < 48 or encrypted[:4] != b"ENC1":
        raise HTTPException(
            status_code=422,
            detail="Invalid ENC1 file format"
        )

    salt = encrypted[4:20]
    nonce = encrypted[20:32]
    ciphertext = encrypted[32:]

    key = create_key(password, salt)

    try:
        aes = AESGCM(key)

        plaintext = aes.decrypt(
            nonce,
            ciphertext,
            None
        )

    except InvalidTag:
        raise HTTPException(
            status_code=422,
            detail="Wrong password or corrupted file"
        )

    return plaintext


# ==================================================
# REQUEST MODEL
# ==================================================

class DecryptRequest(BaseModel):

    filename: str = Field(
        default="C2.txt",
        min_length=1,
        max_length=255
    )

    password: str = Field(
        min_length=1,
        max_length=1024
    )


# ==================================================
# HOME
# ==================================================

@app.get("/")
def home():

    return {
        "service": "WORK_AREA Private Reader",
        "version": "2.0",
        "status": "online"
    }


# ==================================================
# LIST FILES
# ==================================================

@app.get("/files")
def list_files(
    _: None = Depends(verify_token)
):

    commit_sha, files = get_repository_snapshot()

    return {
        "repository": f"{OWNER}/{REPO}",
        "commit": commit_sha,
        "total_files": len(files),
        "files": files
    }


# ==================================================
# FILE METADATA
# ==================================================

@app.get("/meta/{filename:path}")
def metadata(
    filename: str,
    _: None = Depends(verify_token)
):

    data, commit_sha = fetch_file(filename)

    return {
        "filename": filename,
        "commit": commit_sha,
        "total_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "chunk_size": MAX_CHUNK_SIZE,
        "total_chunks": (
            len(data) + MAX_CHUNK_SIZE - 1
        ) // MAX_CHUNK_SIZE
    }


# ==================================================
# DOWNLOAD CHUNKS
# ==================================================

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

    data, commit_sha = fetch_file(filename)

    if offset >= len(data):
        raise HTTPException(
            status_code=416,
            detail="Offset outside file"
        )

    chunk = data[offset:offset + length]

    return {
        "filename": filename,
        "commit": commit_sha,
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


# ==================================================
# DECRYPT FILE
# ==================================================

@app.post("/decrypt")
def decrypt_file(
    request: DecryptRequest,
    _: None = Depends(verify_token)
):

    encrypted_data, commit_sha = fetch_file(
        request.filename
    )

    plaintext = decrypt_data(
        encrypted_data,
        request.password
    )

    if len(plaintext) > MAX_TEXT_SIZE:
        raise HTTPException(
            status_code=413,
            detail="Decrypted text exceeds 500 KB limit"
        )

    try:
        text = plaintext.decode("utf-8")

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=422,
            detail="Decrypted data is not UTF-8 text"
        )

    return {
        "filename": request.filename,
        "commit": commit_sha,
        "status": "decryption_successful",
        "total_bytes": len(plaintext),
        "sha256": hashlib.sha256(
            plaintext
        ).hexdigest(),
        "text": text
    }
