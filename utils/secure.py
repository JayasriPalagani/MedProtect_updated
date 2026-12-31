"""Encrypted workflow built on the unchanged steganography functions."""
import numpy as np
from utils.crypto_token import HEADER, frame_length, open_token, seal
from utils.steganography import (K_DEFAULT, StegoError, build_cover_image, capacity_bits,
                                 embed_data, extract_data, original_size_from_cover,
                                 recover_original)
from utils.token import TokenError, bits_to_bytes, bytes_to_bits, compute_image_hash

LAYERS = ("Token structure", "AES-GCM authentication",
          "Original image integrity", "Re-embedding comparison")


def protect_secure(key, gray, pid, name, dx, doctor):
    if gray.ndim != 2 or gray.dtype != np.uint8 or gray.shape[0] != gray.shape[1] or gray.shape[0] < 16:
        raise StegoError("Image must be square 8-bit grayscale, at least 16 x 16.")
    token = seal(key, pid, name, dx, doctor, compute_image_hash(gray))
    cover = build_cover_image(gray)
    cap = capacity_bits(cover, K_DEFAULT)
    stego = embed_data(cover, bytes_to_bits(token))   # raises if it does not fit
    return {"cover": cover, "stego": stego, "token_bytes": len(token), "capacity_bits": cap}


def verify_secure(key, stego):
    checks = {n: "NOT RUN" for n in LAYERS}
    result = {"authentic": False, "checks": checks, "reason": "", "details": None, "recovered": None}
    step = 0
    try:
        if stego.ndim != 2 or stego.dtype != np.uint8 or stego.shape[0] != stego.shape[1]:
            raise StegoError("Not a square 8-bit grayscale image (cropped or converted?).")
        original_size_from_cover(*stego.shape)
        bits = extract_data(stego)
        total = frame_length(bits_to_bytes(bits[:HEADER * 8]))
        if len(bits) < total * 8:
            raise TokenError("Token is incomplete.")
        token = bits_to_bytes(bits[:total * 8])
        checks[LAYERS[0]], step = "PASS", 1
        info = open_token(key, token)
        checks[LAYERS[1]], step = "PASS", 2
        recovered = recover_original(stego)
        if compute_image_hash(recovered) != info["image_hash"]:
            raise StegoError("Recovered image hash does not match.")
        checks[LAYERS[2]], step = "PASS", 3
        rebuilt = embed_data(build_cover_image(recovered), bytes_to_bits(token))
        if not np.array_equal(rebuilt, stego):
            raise StegoError("Reconstruction mismatch: pixels were modified.")
        checks[LAYERS[3]] = "PASS"
    except (StegoError, TokenError) as e:
        checks[LAYERS[step]], result["reason"] = "FAIL", str(e)
        return result
    result.update(authentic=True, details=info, recovered=recovered,
                  reason="Image is consistent with its protected token and key.")
    return result
