import base64, io, json, os, struct
import cv2, numpy as np, pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app import app
from utils import crypto_token as ct
from utils.secure import LAYERS, protect_secure, verify_secure
from utils.steganography import StegoError, build_cover_image, embed_data
from utils.token import TokenError, compute_image_hash, bytes_to_bits

KEY = os.urandom(32)
F = ("SYN-001", "Synthetic Person", "Test diagnosis", "Dr Test")
IMG = np.random.default_rng(1).integers(0, 256, (64, 64), dtype=np.uint8)


def token():
    return ct.seal(KEY, *F, compute_image_hash(IMG))


def test_roundtrip_nonce_privacy():
    a, b = token(), token()
    assert ct.open_token(KEY, a)["patient_name"] == F[1]
    assert a[9:21] != b[9:21]
    assert not any(v.encode() in a for v in F)


@pytest.mark.parametrize("pos", [0, 4, 8, 9, 25, -1])   # magic, version, length, nonce, data, tag
def test_modified_token(pos):
    t = bytearray(token()); t[pos] ^= 1
    with pytest.raises(TokenError):
        ct.open_token(KEY, bytes(t))


def test_bad_frames_keys_json(monkeypatch):
    for bad in (token()[:-1], token() + b"x", b""):
        with pytest.raises(TokenError):
            ct.open_token(KEY, bad)
    with pytest.raises(TokenError):
        ct.open_token(os.urandom(32), token())
    with pytest.raises(ct.KeyConfigError):
        ct.open_token(b"short", token())
    for value in (None, "abc", base64.b64encode(b"x" * 16).decode()):
        monkeypatch.delenv(ct.ENV, raising=False)
        if value:
            monkeypatch.setenv(ct.ENV, value)
        with pytest.raises(ct.KeyConfigError):
            ct.load_key()
    header = ct.MAGIC + b"\x01" + struct.pack(">I", 3)
    nonce = os.urandom(12)
    with pytest.raises(TokenError, match="content"):
        ct.open_token(KEY, header + nonce + AESGCM(KEY).encrypt(nonce, b"bad", header))


def test_recovery_and_capacity():
    out = protect_secure(KEY, IMG, *F)
    r = verify_secure(KEY, out["stego"])
    assert r["authentic"] and set(r["checks"].values()) == {"PASS"}
    assert np.array_equal(r["recovered"], IMG)
    assert compute_image_hash(r["recovered"]) == compute_image_hash(IMG)
    with pytest.raises(StegoError):
        protect_secure(KEY, IMG[:16, :16], F[0], "n" * 100, "d" * 200, F[3])


@pytest.mark.parametrize("y,x", [(0, 0), (0, 1), (1, 1), (189, 189)])  # original, embedded, filler, last
def test_tampering(y, x):
    s = protect_secure(KEY, IMG, *F)["stego"].copy(); s[y, x] ^= 1
    r = verify_secure(KEY, s)
    assert not r["authentic"] and r["details"] is None


def test_crop_wrong_key_wrong_pair():
    s = protect_secure(KEY, IMG, *F)["stego"]
    assert not verify_secure(KEY, s[:-3, :-3])["authentic"]
    assert verify_secure(os.urandom(32), s)["checks"][LAYERS[1]] == "FAIL"
    swapped = embed_data(build_cover_image(255 - IMG), bytes_to_bits(token()))
    assert verify_secure(KEY, swapped)["checks"][LAYERS[2]] == "FAIL"


def png(a):
    return (io.BytesIO(cv2.imencode(".png", a)[1].tobytes()), "x.png")


def post_protect(c, image):
    data = dict(zip(("patient_id", "patient_name", "diagnosis", "doctor"), F), image=image)
    return c.post("/protect", data=data)


def test_routes(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "OUTPUT_FOLDER", str(tmp_path))
    monkeypatch.setenv(ct.ENV, base64.b64encode(KEY).decode())
    c = app.test_client()
    assert b"successfully" in post_protect(c, png(IMG)).data
    path = next(tmp_path.glob("*_protected.png"))
    url = "/files/" + path.name
    assert c.get(url).status_code == 200
    assert app.test_client().get(url).status_code == 404
    assert c.get("/files/..%2Fapp.py").status_code == 404
    ok = c.post("/verify", data={"image": png(cv2.imread(str(path), 0))}).data
    assert b"VERIFIED" in ok and F[1].encode() in ok
    assert b"REJECTED" in c.post("/verify", data={"image": png(IMG)}).data
    assert b"not a valid image" in post_protect(c, (io.BytesIO(b"junk"), "x.png")).data
    monkeypatch.setenv(ct.ENV, base64.b64encode(os.urandom(32)).decode())
    bad = c.post("/verify", data={"image": png(cv2.imread(str(path), 0))}).data
    assert b"REJECTED" in bad and F[1].encode() not in bad
    monkeypatch.delenv(ct.ENV)
    assert b"missing or invalid" in post_protect(c, png(IMG)).data
