"""Content delivery: single-file download, folder-as-zip download, and
cached JPEG thumbnails. All token-authenticated via the security helpers."""
import io
import os
import logging
import threading
from typing import Optional
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Header, BackgroundTasks
from fastapi.responses import Response, FileResponse, JSONResponse
from web3 import Web3

import filecrypto
from ipfs import pin as pin_retrieved_cid
from configure import IPFS_GATEWAY_URL, contract
from security import verify_auth_token, can_download, require_download_access

logger = logging.getLogger(__name__)

router = APIRouter()


def _pin_retrieved(cid: str):
    """Best-effort local retention after an authorized successful response.

    Pin the original CID (encrypted bytes for sealed files), never plaintext
    or generated thumbnails. Failure must not undo an already served file.
    """
    try:
        pin_retrieved_cid(cid)
        logger.info("Retained retrieved IPFS content cid=%s", cid)
    except Exception as exc:
        logger.warning("Could not pin retrieved IPFS content cid=%s exception=%s; retry on a later read",
                       cid, type(exc).__name__)


def _content_disposition(filename: str) -> str:
    """RFC 6266 attachment header. HTTP headers are latin-1, so a non-ASCII
    name (macOS's narrow no-break space in screenshot names, Bengali, ...)
    goes in filename* percent-encoded, with an ASCII fallback for filename."""
    fallback = filename.encode("ascii", "replace").decode().replace('"', "'")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename)}"


# These handlers use blocking Web3, crypto and rendering calls. Normal def
# makes FastAPI run them in workers instead of stalling the async event loop.
@router.get("/download/{cid}/{filename}")
def download_file_with_name(cid: str, filename: str, background_tasks: BackgroundTasks, x_auth_token: Optional[str] = Header(None)):
    denied = require_download_access(cid, x_auth_token)
    if denied:
        return denied
    logger.info("Serving %s (%s) to %s", filename, cid, verify_auth_token(x_auth_token or ""))
    try:
        # follow_redirects: kubo's gateway 301-redirects /ipfs/{cid} to the
        # subdomain gateway ({cid}.ipfs.localhost)
        with httpx.Client(timeout=30.0, follow_redirects=True) as client:
            response = client.get(f"{IPFS_GATEWAY_URL}/{cid}")
        if response.status_code != 200:
            raise Exception(f"Failed to fetch file from IPFS: {response.status_code}")

        # Sealed uploads decrypt here, after the permission check; legacy
        # plaintext files pass through. A tampered ciphertext raises and
        # lands in the 502 below rather than serving garbage.
        content = filecrypto.maybe_decrypt(response.content)

        background_tasks.add_task(_pin_retrieved, cid)

        # Return the full bytes with an explicit Content-Length (not a chunked
        # StreamingResponse): the reverse proxy speaks HTTP/1.0, where chunked
        # transfer-encoding is invalid, which broke PDF preview through it.
        return Response(
            content=content,
            media_type="application/octet-stream",
            headers={"Content-Disposition": _content_disposition(filename)}
        )

    except httpx.TimeoutException as e:
        logger.warning("IPFS download timeout cid=%s exception=%s", cid, type(e).__name__)
        return JSONResponse(status_code=504, content={
            "error": "IPFS retrieval timed out before the file could be downloaded. Try again shortly.",
            "code": "ipfs_timeout"})
    except httpx.RequestError as e:
        logger.warning("IPFS download connection failed cid=%s exception=%s", cid, type(e).__name__)
        return JSONResponse(status_code=502, content={
            "error": "Could not connect to the IPFS gateway.", "code": "ipfs_connection_failed"})
    except ValueError as e:
        logger.warning("Downloaded file failed decryption cid=%s exception=%s", cid, type(e).__name__)
        return JSONResponse(status_code=502, content={
            "error": "File authentication failed: the active file key does not match, or the ciphertext is damaged.",
            "code": "decryption_failed"})
    except Exception as e:
        logger.exception("Download failed cid=%s exception=%s", cid, type(e).__name__)
        return JSONResponse(status_code=502, content={"error": f"Failed to download file: {str(e) or type(e).__name__}"})


# Download a whole folder as a zip. Token-authenticated; includes files under
# that path the token's address owns or has the DOWNLOAD permission on (so
# folders shared to the user are downloadable from the Shared view too).
@router.get("/download-folder")
def download_folder_zip(path: str, background_tasks: BackgroundTasks, x_auth_token: Optional[str] = Header(None)):
    import zipfile

    address = verify_auth_token(x_auth_token or "")
    if not address:
        logger.warning("Folder download denied for %s: missing or invalid auth token", path)
        return JSONResponse(status_code=401, content={"error": "Missing or invalid auth token"})

    prefix = "/" + "/".join(p for p in path.split("/") if p)
    if prefix == "/":
        return JSONResponse(status_code=400, content={"error": "Invalid folder path"})

    checksum = Web3.to_checksum_address(address)
    entries = []
    for f in contract.functions.getUserFiles(checksum).call():
        cid, full_path = f[0], f[1]
        norm = "/" + "/".join(p for p in full_path.split("/") if p)
        if not norm.startswith(prefix + "/"):
            continue
        if not can_download(cid, address):
            continue
        entries.append((cid, norm[len(prefix) + 1:]))

    if not entries:
        return JSONResponse(status_code=404, content={"error": "Folder is empty"})

    folder_name = prefix.rsplit("/", 1)[-1]
    logger.info("Serving folder %s (%d files) to %s", prefix, len(entries), address)
    buf = io.BytesIO()
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for cid, rel in entries:
                response = client.get(f"{IPFS_GATEWAY_URL}/{cid}")
                if response.status_code == 200:
                    try:
                        zf.writestr(f"{folder_name}/{rel}", filecrypto.maybe_decrypt(response.content))
                        background_tasks.add_task(_pin_retrieved, cid)
                    except ValueError:
                        # One tampered file shouldn't sink the whole zip
                        logger.warning("download-folder: skipping %s (%s), ciphertext failed verification", cid, rel)
                else:
                    logger.warning("download-folder: skipping %s (%s), gateway %s", cid, rel, response.status_code)
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": _content_disposition(f"{folder_name}.zip")},
    )


# --- Thumbnails ---
# Small JPEG previews for image files, generated once per CID with Pillow
# and cached on disk (content is immutable per CID, so the cache never
# stales). Non-image or undecodable content returns 404 and the frontend
# keeps its file-type icon.
THUMBS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "thumbs")
THUMB_SIZE = (320, 320)
# Serialize rendering: PyMuPDF must not be used concurrently from workers.
_thumbnail_render_lock = threading.Lock()


def render_text_thumbnail(content: bytes):
    """Drive-style page snippet for text files. Raises if content isn't UTF-8 text."""
    from PIL import Image, ImageDraw, ImageFont

    text = content[:8192].decode("utf-8")  # raises UnicodeDecodeError on binary
    img = Image.new("RGB", THUMB_SIZE, "#ffffff")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("Menlo.ttc", 13)
    except OSError:
        font = ImageFont.load_default(size=13)

    x, y, line_height = 16, 14, 17
    for line in text.splitlines():
        if y > THUMB_SIZE[1] - line_height:
            break
        draw.text((x, y), line.replace("\t", "    ")[:60], fill="#3c4043", font=font)
        y += line_height
    return img


@router.get("/thumbnail/{cid}")
def get_thumbnail(cid: str, background_tasks: BackgroundTasks, x_auth_token: Optional[str] = Header(None)):
    from PIL import Image

    # CIDs are base32/base58 alphanumeric — reject anything path-like
    if not cid.isalnum():
        return JSONResponse(status_code=400, content={"error": "Invalid CID"})

    denied = require_download_access(cid, x_auth_token)
    if denied:
        return denied

    os.makedirs(THUMBS_DIR, exist_ok=True)
    thumb_path = os.path.join(THUMBS_DIR, f"{cid}.jpg")

    if not os.path.exists(thumb_path):
        try:
            with httpx.Client(timeout=30.0, follow_redirects=True) as client:
                response = client.get(f"{IPFS_GATEWAY_URL}/{cid}")
            if response.status_code != 200:
                return JSONResponse(status_code=502, content={"error": "IPFS gateway could not retrieve the thumbnail source", "code": "ipfs_retrieval_failed"})

            # Decrypt before sniffing the type — sealed bytes all look alike.
            # Authentication failure is distinct from an unsupported image format.
            try:
                content = filecrypto.maybe_decrypt(response.content)
            except ValueError:
                logger.warning("Thumbnail source failed authentication cid=%s", cid)
                return JSONResponse(status_code=502, content={
                    "error": "Thumbnail source does not authenticate with the active file key.",
                    "code": "decryption_failed"})
            with _thumbnail_render_lock:
                if content[:5] == b"%PDF-":
                    # First page of a PDF, rendered via PyMuPDF
                    import fitz
                    doc = fitz.open(stream=content, filetype="pdf")
                    pix = doc[0].get_pixmap(matrix=fitz.Matrix(0.5, 0.5))
                    img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
                    doc.close()
                else:
                    try:
                        img = Image.open(io.BytesIO(content))
                        img = img.convert("RGB")  # flatten alpha/palette for JPEG
                    except Exception:
                        img = render_text_thumbnail(content)  # raises if binary
                img.thumbnail(THUMB_SIZE)
                img.save(thumb_path, "JPEG", quality=70)
        except httpx.TimeoutException as e:
            logger.warning("IPFS thumbnail timeout cid=%s exception=%s", cid, type(e).__name__)
            return JSONResponse(status_code=504, content={
                "error": "IPFS retrieval timed out for the thumbnail.", "code": "ipfs_timeout"})
        except httpx.RequestError as e:
            logger.warning("IPFS thumbnail connection failed cid=%s exception=%s", cid, type(e).__name__)
            return JSONResponse(status_code=502, content={
                "error": "Could not connect to the IPFS gateway.", "code": "ipfs_connection_failed"})
        except Exception as e:
            logger.warning("Thumbnail generation failed cid=%s exception=%s: %s", cid, type(e).__name__, e)
            return JSONResponse(status_code=404, content={"error": "Not a previewable image"})

    # Cached thumbnails also retain their original source, after access checks.
    background_tasks.add_task(_pin_retrieved, cid)
    return FileResponse(
        thumb_path,
        media_type="image/jpeg",
        headers={"Cache-Control": "private, max-age=86400"}
    )
