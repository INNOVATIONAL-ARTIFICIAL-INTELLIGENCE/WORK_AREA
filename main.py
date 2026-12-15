
import urllib.request
import hashlib
import base64

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

app = FastAPI(title="Private Document Reader")

SOURCE_URL = (
    "https://raw.githubusercontent.com/"
    "INNOVATIONAL-ARTIFICIAL-INTELLIGENCE/"
    "WORK_AREA/refs/heads/main/C1.md"
)

MAX_FILE_SIZE = 10 * 1024 * 1024
CHUNK_SIZE = 2048


def fetch_file():
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "PrivateDocumentReader/1.0"}
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        if response.status != 200:
            raise HTTPException(502, "GitHub download failed")

        data = response.read(MAX_FILE_SIZE + 1)

    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(413, "File too large")

    return data


@app.get("/")
def home():
    return {
        "service": "Private Document Reader",
        "status": "online",
        "endpoints": ["/meta", "/chunk"]
    }


@app.get("/meta")
def metadata():
    try:
        data = fetch_file()

        return {
            "status": "success",
            "filename": "C1.md",
            "total_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "chunk_size": CHUNK_SIZE,
            "total_chunks": (
                len(data) + CHUNK_SIZE - 1
            ) // CHUNK_SIZE
        }

    except Exception as e:
        raise HTTPException(502, str(e))


@app.get("/chunk")
def get_chunk(
    offset: int = Query(ge=0),
    length: int = Query(default=2048, ge=1, le=2048)
):
    try:
        data = fetch_file()

        if offset >= len(data):
            raise HTTPException(416, "Offset outside file")

        chunk = data[offset:offset + length]

        return {
            "offset": offset,
            "length": len(chunk),
            "total_bytes": len(data),
            "sha256": hashlib.sha256(chunk).hexdigest(),
            "data_base64": base64.b64encode(chunk).decode("ascii")
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(502, str(e))
