# Offline License PoC

A proof of concept for licensing software that runs on a customer's **fully offline** server.
The office issues a signed **license key**. The client server checks it with no network access
and runs only the services the license allows. The checks are built to resist a customer who has
**root access to the VM**.

Built with Python, `cryptography` (Ed25519, X25519, AES-256-GCM), Pydantic, FastAPI and
SQLAlchemy. 28 automated tests; a one-command demo runs 12 tampering attacks, all blocked.

## How it works

```
        OFFICE (holds the private key)          AIR GAP              CLIENT VM (offline, root user)
 +-------------------------------------+                    +-------------------------------------+
 |                                     |  activation_       |  1. client.cli request               |
 |  2. office.cli issue                | <-- request.json --|     machine identifiers (hashed)     |
 |     - checks the request            |     (USB / email)  |     + a new machine public key       |
 |     - seals each service's key to   |                    |                                     |
 |       the machine key               |                    |  3. client.cli install license.lic   |
 |     - signs with Ed25519            | --- license.lic -->|     verify, store read-only +        |
 |     - records it in registry.db     |                    |     immutable, start tamper log      |
 |                                     |                    |                                     |
 |  office_data/ (never leaves office) |                    |  4. every service call: full offline |
 +-------------------------------------+                    |     check, then decrypt service data |
                                                            +-------------------------------------+
```

A license key is one line of text:

```
INNEFU-LIC1.<base64 JSON: customer, services, dates, machine binding, sealed service keys>.<signature>
```

## The four requirements

| Requirement | How this PoC meets it | Details |
|---|---|---|
| Works completely offline | Verification uses only the public key built into the client. No network calls, no license server, no time server. Requests and licenses travel as small files. | [docs/OFFLINE.md](docs/OFFLINE.md) |
| Client has root on the VM | Layered checks: signature, machine binding, code integrity, clock-rollback detection, tamper-evident state and audit log, and service data that is **encrypted** so patching out a check is not enough. | [docs/SECURITY.md](docs/SECURITY.md) |
| License file immutable | Any change breaks the Ed25519 signature. The installed file is read-only, gets the Linux immutable flag (`chattr +i`) when run as root, and its hash is pinned, so even a swap for another genuine license is caught. | [docs/SECURITY.md](docs/SECURITY.md#3-the-license-file-is-immutable) |
| Other prevention measures | Signed code manifest, planted-module detection, anti-downgrade sequence numbers, grace period, two state copies, hashed fingerprints, encrypted office keys, systemd hardening. | [docs/SECURITY.md](docs/SECURITY.md) |

## Quick start (Windows PowerShell)

Requires Python 3.10 or newer.

```powershell
cd "C:\Users\<you>\Desktop\innefu winter internship\offline-license-poc"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m pytest -q              # 28 passed
python scripts\demo.py           # full story + 12 attacks, all blocked
```

On Linux or macOS use `source .venv/bin/activate` and `python scripts/demo.py`.

## Manual walkthrough

```powershell
# OFFICE: once
python -m office.cli init                 # asks for a passphrase; creates office_data/
python -m office.cli build-client         # encrypts service data, signs the client code

# CLIENT: on the offline machine
python -m client.cli request              # writes activation_request.json

# OFFICE
python -m office.cli issue --request activation_request.json --customer "Demo Corp" --features ocr export --days 365

# CLIENT
python -m client.cli install license.lic
python -m client.cli status
python -m client.cli run ocr --text "scanned passport and invoice"
python -m client.cli run gis              # BLOCKED: not in the license

# Licensed HTTP service (each request is checked)
uvicorn client.service:app --port 8000    # open http://127.0.0.1:8000/docs
```

Step-by-step presentation guide: [docs/DEMO.md](docs/DEMO.md).

## Project layout

```
common/            shared by both sides: license format, signing, encryption helpers
office/            OFFICE ONLY: keys, issuing, registry, client build signing
  assets_src/      plaintext service data (stand-ins for real models and rule sets)
client/            ships to the customer
  guard.py         every offline check, in order
  fingerprint.py   machine identifiers (Linux, Windows, macOS)
  machine_key.py   per-machine key that service keys are sealed to
  state.py         clock high-water mark (two copies) + chained audit log
  integrity.py     verifies the client code against the office-signed manifest
  fileprotect.py   read-only + immutable license file
  service.py       FastAPI service with licensed endpoints
  protect.py       @licensed("feature") decorator for any function
  cli.py           request / install / status / run / verify-code / audit
scripts/demo.py    one-command demonstration with 12 attacks
deploy/            hardened systemd unit for a Linux VM
tests/             28 pytest tests
```

In a real product `office/` and `client/` ship separately. The client must never contain
`office/` or `office_data/`.

## Honest limits

Software running on a machine the customer fully controls can never be made perfectly
tamper-proof. This PoC makes misuse **detectable and expensive**, and makes the service data
unusable without a genuine license for that machine. [docs/SECURITY.md](docs/SECURITY.md) lists
what a determined root user could still do and what would close each gap (compiled builds,
TPM or dongle-held keys, short license periods).
