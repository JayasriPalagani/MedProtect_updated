# app.py  (Phase 6: Protect + Verify)
import os
import re
import uuid

from dotenv import load_dotenv

import cv2
import numpy as np
from flask import Flask, abort, render_template, request, send_from_directory, session

from utils.metrics import MetricsError, calculate_all
from utils.steganography import StegoError, build_cover_image
from utils.token import TokenError
from utils.crypto_token import KeyConfigError, load_key
from utils.secure import protect_secure, verify_secure

load_dotenv()
app = Flask(__name__)
app.secret_key = os.urandom(32)   # signs the session cookie only

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app.config["UPLOAD_FOLDER"] = os.path.join(BASE_DIR, "uploads")
app.config["OUTPUT_FOLDER"] = os.path.join(BASE_DIR, "outputs")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # reject uploads over 16 MB

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
os.makedirs(app.config["OUTPUT_FOLDER"], exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "bmp"}
TARGET_SIZE = 512                                   # images are normalized to 512 x 512
SAFE_NAME = re.compile(r"^[0-9a-f]{32}_(original|protected)\.png$")

# ---------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def load_gray_image(file_storage):
    """Read an uploaded file as an 8-bit grayscale 512x512 image."""
    data = np.frombuffer(file_storage.read(), dtype=np.uint8)
    gray = cv2.imdecode(data, cv2.IMREAD_GRAYSCALE)
    if gray is None:
        raise ValueError("The file is not a valid image.")
    height, width = gray.shape
    if (height, width) != (TARGET_SIZE, TARGET_SIZE):
        interp = cv2.INTER_AREA if max(height, width) > TARGET_SIZE else cv2.INTER_CUBIC
        gray = cv2.resize(gray, (TARGET_SIZE, TARGET_SIZE), interpolation=interp)
    return gray, (width, height)


def save_png(path, image):
    """Save as PNG (lossless). imencode + tofile also works with unusual folder names."""
    ok, buffer = cv2.imencode(".png", image)
    if not ok:
        raise ValueError("Could not save the image.")
    buffer.tofile(path)


# ---------------------------------------------------------------
# Routes
# ---------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/protect", methods=["GET", "POST"])
def protect():
    result = None
    error = None

    if request.method == "POST":
        try:
            file = request.files.get("image")
            if file is None or file.filename == "":
                raise ValueError("Please choose an image file.")
            if not allowed_file(file.filename):
                raise ValueError("Only PNG, JPG, JPEG or BMP images are accepted.")

            gray, (orig_w, orig_h) = load_gray_image(file)

            key = load_key()
            out = protect_secure(
                key, gray,
                request.form.get("patient_id", ""),
                request.form.get("patient_name", ""),
                request.form.get("diagnosis", ""),
                request.form.get("doctor", ""),
            )
            stego, cover = out["stego"], out["cover"]

            # Self-check: the protected image must verify and recover the original exactly
            check = verify_secure(key, stego)
            if not check["authentic"] or not np.array_equal(check["recovered"], gray):
                raise ValueError("Internal self-check failed. The image was not saved.")

            metrics = calculate_all(cover, stego)
            psnr_text = ("Infinity (identical)" if metrics["psnr"] == float("inf")
                         else f"{metrics['psnr']} dB")

            uid = uuid.uuid4().hex
            original_name = f"{uid}_original.png"
            protected_name = f"{uid}_protected.png"
            save_png(os.path.join(app.config["OUTPUT_FOLDER"], original_name), gray)
            save_png(os.path.join(app.config["OUTPUT_FOLDER"], protected_name), stego)

            session["files"] = session.get("files", [])[-10:] + [original_name, protected_name]

            result = {
                "original_name": original_name,
                "protected_name": protected_name,
                "uploaded_size": f"{orig_w} x {orig_h}",
                "normalized_size": f"{gray.shape[1]} x {gray.shape[0]}",
                "protected_size": f"{stego.shape[1]} x {stego.shape[0]}",
                "token_bytes": out["token_bytes"],
                "capacity_bytes": out["capacity_bits"] // 8,
                "mse": metrics["mse"],
                "psnr": psnr_text,
                "ssim": metrics["ssim"],
            }
        except cv2.error:
            error = "The image could not be processed."
        except (ValueError, TokenError, StegoError, MetricsError, KeyConfigError) as e:
            error = str(e)

    return render_template("protect.html", result=result, error=error, form=request.form)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    result = None
    error = None

    if request.method == "POST":
        try:
            file = request.files.get("image")
            if file is None or file.filename == "":
                raise ValueError("Please choose a protected image.")
            if not file.filename.lower().endswith(".png"):
                raise ValueError("Only PNG files can be verified. "
                                 "A JPG or other format would have destroyed the hidden data.")

            data = np.frombuffer(file.read(), dtype=np.uint8)
            # IMREAD_UNCHANGED keeps the file exactly as saved (no colour conversion)
            img = cv2.imdecode(data, cv2.IMREAD_UNCHANGED)
            if img is None:
                raise ValueError("The file is not a valid image.")

            # A protected image is saved as 8-bit grayscale. If it was re-saved as
            # colour, accept it only when all channels are equal; otherwise
            # verify_image rejects it at step 1.
            if (img.ndim == 3 and img.dtype == np.uint8 and img.shape[2] >= 3
                    and np.array_equal(img[:, :, 0], img[:, :, 1])
                    and np.array_equal(img[:, :, 0], img[:, :, 2])):
                img = np.ascontiguousarray(img[:, :, 0])

            check = verify_secure(load_key(), img)

            result = {k: check[k] for k in ("authentic", "reason", "checks", "details")}
            result["size"] = f"{img.shape[1]} x {img.shape[0]}"

            if check["authentic"]:
                uid = uuid.uuid4().hex
                recovered_name = f"{uid}_original.png"
                save_png(os.path.join(app.config["OUTPUT_FOLDER"], recovered_name),
                         check["recovered"])
                session["files"] = session.get("files", [])[-10:] + [recovered_name]
                result["recovered_name"] = recovered_name
                result["metrics"] = calculate_all(build_cover_image(check["recovered"]), img)
                result["recovered_size"] = (f"{check['recovered'].shape[1]} x "
                                            f"{check['recovered'].shape[0]}")
        except cv2.error:
            error = "The image could not be processed."
        except (ValueError, TokenError, StegoError, MetricsError, KeyConfigError) as e:
            error = str(e)

    return render_template("verify.html", result=result, error=error)


@app.route("/files/<name>")
def files(name):
    """Show or download a file from the outputs folder (only our own safe names)."""
    if not SAFE_NAME.fullmatch(name) or name not in session.get("files", []):
        abort(404)
    as_download = request.args.get("download") == "1"
    download_name = ("MedProtect_recovered_original.png" if name.endswith("_original.png")
                     else "MedProtect_protected.png")
    return send_from_directory(app.config["OUTPUT_FOLDER"], name,
                               as_attachment=as_download,
                               download_name=download_name)


@app.errorhandler(413)
def too_large(_):
    return "File is too large (maximum 16 MB).", 413


if __name__ == "__main__":
    app.run(debug=False)
