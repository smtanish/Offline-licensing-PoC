# Offline License PoC

A proof of concept for licensing software that runs on a customer's **fully offline** server.
The office issues a signed **license key**. The client server checks it with no network access
and runs only the services the license allows. The checks are built to resist a customer who has
**root access to the VM**.

Built with Python, `cryptography` (Ed25519, X25519, AES-256-GCM, HKDF, HMAC), Pydantic, FastAPI,
SQLAlchemy and Cython. 35 automated tests; a one-command demo runs 15 tampering attacks and 2
office-side checks, all passing.

**Technical deep dive:** [docs/TECHNICAL.md](docs/TECHNICAL.md) explains every component, the
cryptography, the full lifecycle and all the anti-tampering layers.

## How it works

```
        OFFICE (holds the private key)          AIR GAP              CLIENT VM (offline, root user)
 +-------------------------------------+                    +-------------------------------------+
 |                                     |  activation_       |  1. client request                   |
 |  2. office issue (90 days)          | <-- request.json --|     machine identifiers (hashed)     |
 |     - seals this period's service   |     (USB / email)  |     + a new machine public key       |
 |       keys to the machine key       |                    |                                     |
 |     - seals a watermark key         |                    |  3. client install license.lic       |
 |     - signs with Ed25519            | --- license.lic -->|     verify, read-only + immutable    |
 |     - records it in registry.db     |                    |                                     |
 |                                     | <-- audit_report --|  4. every service call: full check,  |
 |  rotate-keys each data period       | --- update ------->|     decrypt data chunk by chunk,     |
 |  trace leaked outputs               |                    |     second check, watermark output   |
 |  office_data/ (never leaves office) |                    |                                     |
 +-------------------------------------+                    +-------------------------------------+
```

## The four requirements

| Requirement | How this PoC meets it | Details |
|---|---|---|
| Works completely offline | Verification uses only the public key built into the client. No network calls, no license server, no time server. Requests, licenses, updates and audit reports travel as files. | [docs/OFFLINE.md](docs/OFFLINE.md) |
| Client has root on the VM | 19 layers: signature, machine binding, encrypted service data, code integrity, clock-rollback detection, tamper-evident state and audit log, compiled release, short licenses, new keys every data period, chunked decryption, hidden second checks, watermarked outputs, audit reviews. | [docs/SECURITY.md](docs/SECURITY.md) |
| License file immutable | Any change breaks the Ed25519 signature. The installed file is read-only, gets `chattr +i` on Linux as root, and its hash is pinned, so even a swap for another genuine license is caught. | [docs/SECURITY.md](docs/SECURITY.md#3-the-license-file-is-immutable) |
| Other prevention measures | See the table in [docs/SECURITY.md](docs/SECURITY.md), section 1, and the honest list of what remains in section 4. | [docs/SECURITY.md](docs/SECURITY.md) |

## Quick start (Windows PowerShell)

Requires Python 3.10 or newer.

```powershell
cd "C:\Users\<you>\Desktop\innefu winter internship\offline-license-poc"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m pytest -q              # 35 passed
python scripts\demo.py           # full story + 15 attacks + 2 office checks
```

On Linux or macOS use `source .venv/bin/activate` and `python scripts/demo.py`.

## Manual walkthrough

```powershell
# OFFICE: once
python -m office.cli init                 # asks for a passphrase; creates office_data/
python -m office.cli build-client         # encrypts service data (period E1), signs the client

# CLIENT: on the offline machine
python -m client.cli request              # writes activation_request.json

# OFFICE
python -m office.cli issue --request activation_request.json --customer "Demo Corp" --features ocr export

# CLIENT
python -m client.cli install license.lic
python -m client.cli status
python -m client.cli run ocr --text "scanned passport and invoice" --out result.json
python -m client.cli run gis              # BLOCKED: not in the license
python -m client.cli audit-report         # for the office, at renewal

# OFFICE
python -m office.cli trace result.json            # which license produced it? was it edited?
python -m office.cli review-audit audit_report.json
python -m office.cli rotate-keys                  # next data period: then build-client + renewals

# Licensed HTTP service (each request is checked, each result watermarked)
uvicorn client.service:app --port 8000    # open http://127.0.0.1:8000/docs
```

## Compiled release (what a customer should receive)

```powershell
pip install cython
python scripts\build_release.py           # -> dist\client-release\
```

Compiles every client and shared module to native code with Cython, removes the `.py` sources,
signs a manifest of the compiled files, and adds `run_client.py`. Build on the same OS and Python
version as the customer machine; Windows needs "Build Tools for Visual Studio".

## Project layout

```
common/            shared: license format, crypto helpers, watermarking, constants (policy)
office/            OFFICE ONLY: keys and data periods, issuing, registry, build signing,
                   forensics (trace outputs, review audit reports)
  assets_src/      plaintext service data (stand-ins for real models and rule sets)
client/            ships to the customer (compiled in a release)
  guard.py         every offline check, in order
  assets.py        chunked, per-period encrypted service data
  engine.py        the service logic + hidden second checks and quiet degradation
  consistency.py   independent second opinion on the license
  fingerprint.py   machine identifiers (Linux, Windows, macOS)
  machine_key.py   per-machine key that service keys are sealed to
  state.py         clock high-water mark (two copies) + chained audit log
  integrity.py     verifies code and data against the office-signed manifest
  fileprotect.py   read-only + immutable license file
  service.py       FastAPI service with licensed, watermarked endpoints
  protect.py       @licensed("feature") decorator for any function
  cli.py           request / install / status / run / verify-code / audit / audit-report
scripts/demo.py           one-command demonstration
scripts/build_release.py  compiled client release
deploy/            hardened systemd unit for a Linux VM
tests/             35 pytest tests
```

## Honest limits

An expert with root can still, with real reverse-engineering effort, keep using **services they
paid for** on more machines or for longer **within the current data period**. They cannot unlock
unpaid services or future data. [docs/SECURITY.md](docs/SECURITY.md) section 4 lists each remaining
route; removing them needs a TPM or dongle, or a sealed appliance where the customer has no root.
