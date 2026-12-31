"""Usage: python -m experiments.run --images samples --repeats 30
A = legacy plain JSON token, B = AES-256-GCM token. All data is synthetic."""
import argparse, csv, glob, hashlib, os, time
import cv2, numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from utils.crypto_token import open_token, seal
from utils.metrics import calculate_mse, calculate_psnr, calculate_ssim
from utils.secure import protect_secure, verify_secure
from utils.steganography import build_cover_image, protect_image, verify_image
from utils.token import build_token, compute_image_hash

F = ("SYN-001", "Synthetic Person", "Test diagnosis", "Dr Test")


def timed(fn, *a):
    t = time.perf_counter(); r = fn(*a)
    return r, (time.perf_counter() - t) * 1000


ap = argparse.ArgumentParser()
ap.add_argument("--images", default="samples"); ap.add_argument("--repeats", type=int, default=30)
args = ap.parse_args()
key, rng, rows, seen = os.urandom(32), np.random.default_rng(0), [], set()
for path in sorted(glob.glob(os.path.join(args.images, "*"))):
    g = cv2.imread(path, cv2.IMREAD_GRAYSCALE)
    if g is None:
        continue
    g = cv2.resize(g, (512, 512))
    digest = hashlib.sha256(g.tobytes()).hexdigest()
    if digest in seen:
        continue
    seen.add(digest)
    for method in ("A_plain", "B_aes_gcm"):
        data = {}
        for _ in range(args.repeats):
            if method == "A_plain":
                out, tp = timed(protect_image, g, *F); check, tv = timed(verify_image, out["stego"])
                _, te = timed(build_token, *F, compute_image_hash(g)); td = None
            else:
                out, tp = timed(protect_secure, key, g, *F); check, tv = timed(verify_secure, key, out["stego"])
                tok, te = timed(seal, key, *F, compute_image_hash(g)); _, td = timed(open_token, key, tok)
            for k, v in (("protect_ms", tp), ("verify_ms", tv), ("token_build_ms", te), ("decrypt_ms", td)):
                if v is not None:
                    data.setdefault(k, []).append(v)
        verify = (lambda s: verify_image(s)) if method == "A_plain" else (lambda s: verify_secure(key, s))
        s, c = out["stego"], out["cover"]
        caught, trials = 0, 200
        for i in range(trials):                      # threat: +-1 edit of one random pixel
            bad = s.copy(); y, x = rng.integers(0, s.shape[0], 2); bad[y, x] ^= 1
            caught += not verify(bad)["authentic"]
        row = {"image": os.path.basename(path), "method": method,
               "token_bytes": out["token_bytes"], "capacity_bytes": out["capacity_bits"] // 8,
               "utilization_pct": 100 * out["token_bytes"] * 8 / out["capacity_bits"],
               "mse": calculate_mse(c, s), "psnr_db": calculate_psnr(c, s), "ssim": calculate_ssim(c, s),
               "exact_recovery": int(np.array_equal(check["recovered"], g)),
               "untampered_accepted": int(check["authentic"]),
               "pixel_tamper_detected": caught, "pixel_tamper_trials": trials,
               "crop_rejected": int(not verify(s[:-3, :-3])["authentic"])}
        for k, v in data.items():
            row[k + "_mean"], row[k + "_sd"] = np.mean(v), np.std(v, ddof=1)
        rows.append(row)
if not rows:
    raise SystemExit("No images found.")
fields = list(dict.fromkeys(k for r in rows for k in r))
with open("experiments/results/comparison.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(rows)
fig, axes = plt.subplots(1, 3, figsize=(11, 3))
for ax, k in zip(axes, ("token_bytes", "psnr_db", "protect_ms_mean")):
    ax.bar(["plain", "AES-GCM"], [np.mean([r[k] for r in rows if r["method"] == m]) for m in ("A_plain", "B_aes_gcm")])
    ax.set_title(k)
plt.tight_layout(); plt.savefig("experiments/results/comparison.png", dpi=150)
for r in rows:
    print({k: (round(float(v), 4) if isinstance(v, float) else v) for k, v in r.items()})
