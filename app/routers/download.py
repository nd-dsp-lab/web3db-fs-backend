"""Content delivery: single-file download, folder-as-zip download, and
cached JPEG thumbnails. All token-authenticated via the security helpers."""
import io
import os
import logging
from typing import Optional
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Header
from fastapi.responses import Response, FileResponse, JSONResponse
from web3 import Web3

import filecrypto
import keyclient
from configure import IPFS_GATEWAY_URL, contract
from security import verify_auth_token, can_download, require_download_access

logger = logging.getLogger(__name__)

router = APIRouter()


def _content_disposition(filename: str) -> str:
    """RFC 6266 attachment header. HTTP headers are latin-1, so a non-ASCII
    name (macOS's narrow no-break space in screenshot names, Bengali, ...)
    goes in filename* percent-encoded, with an ASCII fallback for filename."""
    fallback = filename.encode("ascii", "replace").decode().replace('"', "'")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename)}"


async def _decrypt_content(content: bytes, cid: str, address: str) -> bytes:
    """Decrypt an IPFS payload.

    Split-model DEK envelopes go through the key service: the embedded DEK is
    re-wrapped for this node (after the on-chain ACL check) and then used to
    decrypt. Legacy single-master-key files and plain pre-encryption files fall
    back to maybe_decrypt untouched.
    """
    if filecrypto.is_dek_envelope(content):
        wrapped_dek, sealed = filecrypto.split_dek_envelope(content)
        rewrapped = await keyclient.rewrap(wrapped_dek, cid, address)
        dek = keyclient.unwrap_dek(rewrapped)
        return filecrypto.decrypt_with_dek(sealed, dek)
    return filecrypto.maybe_decrypt(content)


# endpoint for downloading a file from ipfs -> updated
@router.get("/download/{cid}/{filename}")
async def download_file_with_name(cid: str, filename: str, x_auth_token: Optional[str] = Header(None)):
    denied = require_download_access(cid, x_auth_token)
    if denied:
        return denied
    address = verify_auth_token(x_auth_token or "")
    logger.info("Serving %s (%s) to %s", filename, cid, address)
    try:
        # follow_redirects: kubo's gateway 301-redirects /ipfs/{cid} to the
        # subdomain gateway ({cid}.ipfs.localhost)
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            # Get file from IPFS using GET (updated from POST)
            # response = await client.get(f"{IPFS_API_URL}/cat", params={"arg": cid})
            response = await client.get(f"{IPFS_GATEWAY_URL}/{cid}")
        if response.status_code != 200:
            raise Exception(f"Failed to fetch file from IPFS: {response.status_code}")

        # Sealed uploads decrypt here, after the permission check; legacy
        # plaintext files pass through. A tampered ciphertext raises and
        # lands in the 502 below rather than serving garbage.
        content = await _decrypt_content(response.content, cid, address)

        # Return the full bytes with an explicit Content-Length (not a chunked
        # StreamingResponse): the reverse proxy speaks HTTP/1.0, where chunked
        # transfer-encoding is invalid, which broke PDF preview through it.
        return Response(
            content=content,
            media_type="application/octet-stream",
            headers={"Content-Disposition": _content_disposition(filename)}
        )

    except Exception as e:
        logger.error("Download failed: %s", e)
        return JSONResponse(status_code=502, content={"error": f"Failed to download file: {str(e)}"})


# Download a whole folder as a zip. Token-authenticated; includes files under
# that path the token's address owns or has the DOWNLOAD permission on (so
# folders shared to the user are downloadable from the Shared view too).
@router.get("/download-folder")
async def download_folder_zip(path: str, x_auth_token: Optional[str] = Header(None)):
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
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for cid, rel in entries:
                response = await client.get(f"{IPFS_GATEWAY_URL}/{cid}")
                if response.status_code == 200:
                    try:
                        zf.writestr(f"{folder_name}/{rel}", await _decrypt_content(response.content, cid, address))
                    except Exception:
                        # One undecryptable file (tampered ciphertext, key-service
                        # error, or missing key-service config) shouldn't sink the
                        # whole zip; skip it and deliver the rest.
                        logger.warning("download-folder: skipping %s (%s), decryption failed",
                                       cid, rel, exc_info=True)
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
async def get_thumbnail(cid: str, x_auth_token: Optional[str] = Header(None)):
    from PIL import Image

    # CIDs are base32/base58 alphanumeric — reject anything path-like
    if not cid.isalnum():
        return JSONResponse(status_code=400, content={"error": "Invalid CID"})

    denied = require_download_access(cid, x_auth_token)
    if denied:
        return denied
    address = verify_auth_token(x_auth_token or "")

    os.makedirs(THUMBS_DIR, exist_ok=True)
    thumb_path = os.path.join(THUMBS_DIR, f"{cid}.jpg")

    if not os.path.exists(thumb_path):
        try:
            async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
                response = await client.get(f"{IPFS_GATEWAY_URL}/{cid}")
            if response.status_code != 200:
                return JSONResponse(status_code=404, content={"error": "File not found on IPFS"})

            # Decrypt before sniffing the type — sealed bytes all look alike.
            # A verification failure raises into the except below -> 404.
            content = await _decrypt_content(response.content, cid, address)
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
        except Exception as e:
            logger.warning("Thumbnail generation failed for %s: %s", cid, e)
            return JSONResponse(status_code=404, content={"error": "Not a previewable image"})

    return FileResponse(
        thumb_path,
        media_type="image/jpeg",
        headers={"Cache-Control": "private, max-age=86400"}
    )
