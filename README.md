# FinSecure · Information Security Assignments 1–3

FinSecure is a Django prototype for an Indonesian online lender (pinjol). Borrowers complete e-KYC, submit a loan, and choose which private documents an assigned officer can access. Borrowers can sign and verify PDF attachments.

## Features

- **Assignment 1 · Encrypted vault.** Personal details, ID images, income documents, selfie videos, and loan records are sealed in the vault. Owner access requires an unlocked vault. The benchmark preserves the coursework’s AES-256-CBC, DES-CBC, and RC4 copies with HMAC-SHA256. Filenames and MIME types for vault documents come from encrypted metadata.
- **Assignment 2 · Consent-based sharing.** An officer assigned to an existing submitted loan requests immutable document versions. The borrower approves a subset for a fixed period or rejects the request. Approval generates a fresh AES-256-GCM key for the grant. The borrower exports the RSA-OAEP-encrypted envelope and sends it outside the application. The officer imports it and downloads the approved copies. The key is encrypted under each party’s vault master key at rest. Officers can cancel pending requests and borrowers can revoke active access.
- **Assignment 3 · PDF signatures.** The borrower unlocks a separate signing key and explicitly confirms first-time key creation. The application embeds the signature and saves an encrypted new version after checking signer identity and revision integrity. Verification distinguishes recognized signers, unknown signers, invalid signatures, unsigned PDFs, and unreadable files.

## Project structure

- `vault/` covers document encryption, the keyring, e-KYC, loan submission, benchmarks, and document versions.
- `key_management/` covers RSA key pairs, MUK wrapping, AES-GCM, and recipient key envelopes.
- `sharing/` covers officer assignments, requests, grants, encrypted copies, and audit events.
- `signatures/` covers PDF signing, the certificate registry, and verification.
- `accounts/`, `pages/`, `templates/`, and `django_project/` cover authentication, pages, and Django configuration.

## Local setup

Install Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). Use Python 3.12 for this setup, especially if you plan to enable webcam liveness. uv can download Python 3.12 if it is missing. The default database is SQLite and starts as a local `db.sqlite3` file.

### Install and prepare the database

```bash
git clone https://github.com/erlanggardr/finsecure.git
cd finsecure
uv sync --locked --inexact --python 3.12
uv run --no-sync python manage.py migrate
```

Run the remaining commands from the `finsecure` directory. The base install accepts a selfie video file. For a webcam challenge, install the optional [liveness dependencies](#enable-webcam-liveness) before starting the server.

### Create the Django superuser

```bash
uv run --no-sync python manage.py createsuperuser
```

Enter a username, an email address if desired, and a password. Django hides the password as you type. Run this once per local database. Use this account to manage users and assign loan officers in Django admin. Create separate borrower and officer accounts through the app for the demo.

### Start FinSecure

```bash
uv run --no-sync python manage.py runserver
```

- Open [FinSecure](http://127.0.0.1:8000/) to sign up as a borrower or officer.
- Open [Django admin](http://127.0.0.1:8000/admin/) and sign in with the superuser's username and password.

Vault files go to `vault_data/` and private shared ciphertext goes to `sharing_vault_data/`.

## Demo

1. Create separate borrower and officer accounts. As the borrower, open **My application**, complete e-KYC, submit a loan, and copy the **Loan ID** shown on that page.
2. In Django admin, open **Users**, add the officer to the `lending_officer` group created by `uv run python manage.py migrate`, and save. Under **Sharing**, add a **Loan officer assignment** using the borrower, officer, and submitted Loan ID.
3. As the borrower, open **Sign PDF**, select an uploaded PDF and enter the vault password. Confirm key creation on the first signing. Download the new signed version.
4. As the officer, open **Document sharing**, create a sharing key, and request the signed version or an image from the assigned loan. Use **Cancel request** to withdraw a pending request.
5. As the borrower, open the request and approve the specific versions and expiry, or reject it. Export the encrypted JSON key after approval and transfer it to the officer outside FinSecure.
6. As the officer, import the JSON key, download the approved PDF, and upload it to **Verify PDF**. For third-party verification, run `pdfsig -nocert signed.pdf` with Poppler installed.
7. As the borrower, click **Revoke access**. The officer loses future downloads. Previously downloaded copies remain with the recipient. The vault retains versions referenced by signatures or sharing requests.

The PDF’s signing time is a signer claim. FinSecure does not verify an independent timestamp. Its self-signed certificates can be trusted manually in a third-party reader after confirming the certificate fingerprint.

The Docker image starts one threaded Gunicorn worker because the unlocked vault keyring is process-local. DES and RC4 are retained for coursework comparison. The legacy ciphers and this process-local key setup are unsuitable for a production financial service.

## Enable webcam liveness

The server picks one instruction at random (smile, surprise, turn left or right, blink). The browser records about 7 seconds of video, the server decodes frames from that same video, and the video is stored only if the instruction is detected. Frames stay in memory and are never written to disk. A challenge works once and expires after two minutes, and a user gets 10 attempts per hour.

The models come from [manhcuong02/eKYC](https://github.com/manhcuong02/eKYC) (MTCNN, emotion, face orientation and blink detection). That repo is a desktop app, so only its model classes are imported. The server-side checking logic is adapted from a Django port of it.

After the [base install](#install-and-prepare-the-database), run these commands from the FinSecure directory.

```bash
git submodule update --init
uv pip install --python .venv --index-url https://download.pytorch.org/whl/cpu torch==2.5.1 torchvision==0.20.1
uv pip install --python .venv -r requirements-liveness.txt
```

Start or restart the server. Open **My application**, go to the selfie video step, and allow camera access when the browser prompts you.

- The submodule lives at `vendor/ekyc` and includes the weights FinSecure uses. The first check loads the models.
- The check starts automatically when the submodule is initialized. `EKYC_PATH` can override the checkout path. Set `LIVENESS_ENGINE=off` to use normal video upload.
- Use `uv run --no-sync` after installing the optional dependencies so uv leaves them installed. The standard Docker image uses the base dependencies and skips the submodule.
- Browsers allow camera access on `localhost` or HTTPS.

### Trying it on a phone

The camera needs HTTPS, so serve it with a self-signed certificate:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=<laptop-ip>" -addext "subjectAltName=IP:<laptop-ip>"

DJANGO_ALLOWED_HOSTS=<laptop-ip> DJANGO_CSRF_TRUSTED_ORIGINS=https://<laptop-ip>:8443 \
uv run --no-sync gunicorn django_project.wsgi -b 0.0.0.0:8443 \
  --certfile certs/cert.pem --keyfile certs/key.pem \
  --workers 1 --worker-class gthread --threads 8 --timeout 120
```

Open `https://<laptop-ip>:8443` on a phone on the same Wi-Fi and accept the certificate warning. Use a single worker, because the session keys live in the memory of one process. Allow port 8443 in the laptop firewall.

### Limits

- Liveness is a 2D challenge-response check. A replayed video or a deepfake can pass it, and there is no face match against the ID card.
- The eKYC repo has no license file, so check its terms before using it beyond this assignment.

## Tests and benchmark

```bash
uv run --no-sync python manage.py check
uv run --no-sync python manage.py makemigrations --check --dry-run
uv run --no-sync python manage.py test
uv run --no-sync python -m pytest --disable-plugin-autoload -q signatures/tests
uv run --no-sync python manage.py benchmark_vault
```

The suite runs without Torch. Two frame-decoding tests require OpenCV, and the third-party PDF test requires Poppler’s `pdfsig`. Benchmark results are written to `bench_out/`.

## Other links or AI Chat we use:
- https://claude.ai/share/9ef6f9cb-3048-467f-a655-f82bba41020f
- https://claude.ai/share/a8ecbb9a-b0ef-46e1-b1b8-36ad6642676b
- https://chatgpt.com/share/6b0f8f99-b3e4-83ec-824c-89958b5e24ba
- https://github.com/manhcuong02/eKYC
- https://claude.ai/share/b77cbd87-405c-4e53-8eb2-4179c954259e 
