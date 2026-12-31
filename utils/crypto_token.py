"""AES-256-GCM token.  MPGC(4) | version(1) | length(4) | nonce(12) | ciphertext(length) | tag(16)
The first 9 bytes are authenticated as AAD. `length` is the ciphertext length."""
import base64, json, os, struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from utils.token import TokenError, build_token

MAGIC, VERSION, ENV = b"MPGC", 1, "MEDPROTECT_AES_KEY"
HEADER, NONCE, TAG, MAX_LEN = 9, 12, 16, 4096


class KeyConfigError(Exception):
    pass


def load_key():
    try:
        key = base64.b64decode(os.environ.get(ENV, ""), validate=True)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise KeyConfigError(f"{ENV} is missing or invalid (need Base64 of 32 bytes).")
    return key


def _check_key(key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise KeyConfigError("AES-256 key must be exactly 32 bytes.")


def seal(key, pid, name, dx, doctor, image_hash):
    _check_key(key)
    # reuse the legacy builder for field validation, then take only its JSON payload
    payload = build_token(pid, name, dx, doctor, image_hash)[6:-4]
    header = MAGIC + bytes([VERSION]) + struct.pack(">I", len(payload))
    nonce = os.urandom(NONCE)
    return header + nonce + AESGCM(key).encrypt(nonce, payload, header)


def frame_length(header):
    """Validate the 9-byte header and return the total token length."""
    if len(header) < HEADER or header[:4] != MAGIC:
        raise TokenError("No encrypted MedProtect token found.")
    if header[4] != VERSION:
        raise TokenError("Unsupported token version.")
    length = struct.unpack(">I", header[5:9])[0]
    if not 1 <= length <= MAX_LEN:
        raise TokenError("Token length is invalid.")
    return HEADER + NONCE + length + TAG


def open_token(key, token):
    _check_key(key)
    if len(token) != frame_length(token[:HEADER]):
        raise TokenError("Token is truncated or has extra bytes.")
    try:
        plain = AESGCM(key).decrypt(token[9:21], token[21:], token[:9])
    except InvalidTag:
        raise TokenError("Authentication failed: wrong key or altered token.") from None
    try:
        p = json.loads(plain.decode("utf-8"))
        info = {"patient_id": p["pid"], "patient_name": p["name"], "diagnosis": p["dx"],
                "doctor": p["doc"], "image_hash": p["hash"]}
        if not all(isinstance(v, str) for v in info.values()) or len(info["image_hash"]) != 64:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise TokenError("Token content is not valid.") from None
    return info
