# MedProtect
Patient details are encrypted with AES-256-GCM and hidden in a medical image using interpolation and center folding (k=3). No database. Research prototype: not clinically validated or regulatory compliant.

## Run (Windows PowerShell)
    python -m venv venv
    .\venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process RemoteSigned
    pip install -r requirements.txt
    Copy-Item .env.example .env
    python generate_key.py           # paste the printed line into .env, replacing the placeholder
    python app.py                    # open http://127.0.0.1:5000
    python -m pytest tests/test_secure.py
    Get-ChildItem tests\test_[!s]*.py, tests\test_steg_?.py | % { $env:PYTHONPATH="."; python $_ }
    python -m experiments.run --images samples --repeats 30

**Key:** keep a copy in a password manager. Never commit it. If it is lost, the patient details cannot be read again.

**Use:** Protect → fill in the form, upload, download the PNG. Verify → upload that exact PNG. All four checks must PASS. A check after a failure shows NOT RUN. Damage to embedded pixels can make "Token structure" fail before AES is reached.

## How it works
image → 512×512 grayscale → SHA-256 → JSON → AES-256-GCM → bits → interpolate and embed (1534×1534).
Token: `MPGC(4) | version(1) | length(4) | nonce(12) | ciphertext | tag(16)`; the first 9 bytes are authenticated (AAD). No CRC, since GCM already detects changes.
Verify: structure → decrypt → recover pixels at (3i,3j) and compare hash → re-embed and compare every pixel.

## Differences from the base paper (Muhammad et al., JEEEMI 7(4), 2025, doi:10.35882/jeeemi.v7i4.977)
| Topic | Paper | This repository | Now |
|---|---|---|---|
| Extraction | absolute difference, skips 0 (loses sign and a valid value) | signed difference | unchanged |
| Filler pixels | average of surroundings, missing = 0 | average of 4 original corners | unchanged |
| Payload | no encryption, "keyless" | plain JSON + CRC32 | AES-256-GCM (needs a key) |
| Integrity | quality and statistics only | hash + re-embed | GCM + hash + re-embed |

So do **not** describe the final system as keyless. The old plain-token functions remain for legacy images, but the web app now verifies only encrypted ones.

## Metrics
MSE = mean((cover − stego)²); PSNR = 10·log10(255²/MSE); SSIM = scikit-image, data_range 255. They compare the interpolated cover with the protected image, not the 512×512 original.

## Limitations
No user accounts, HTTPS or CSRF protection. Recovered and original images are stored unencrypted in `outputs/`; delete them after use. JPEG, resizing or cropping destroys the data. Anyone holding the key can create valid images. Timings depend on the computer.
