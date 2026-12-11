# Offline License PoC: Technical Guide

## Summary

The PoC licenses software that runs on a customer server with **no network at all**, where the customer's administrator has **root**. The office issues a signed license key. The client checks it offline before every service call, and the data each service needs is encrypted so that only a genuine license for that machine can unlock it. 35 automated tests pass, and a demo script runs 15 tampering attacks and 2 office-side checks, all passing. A second hardening round added a compiled release, 90-day licenses, new data keys each period, chunked decryption, hidden second checks, watermarked outputs and audit reviews.

Three roles:

| Role | Where | Holds | Does |
| --- | --- | --- | --- |
| Office (issuer) | Innefu office machine | Private signing key, per-service encryption keys, license registry | Signs licenses, builds and signs the client package |
| Transport | USB or approved email | Two small files, neither secret | Carries the activation request in and the license out |
| Client (verifier) | Customer's offline VM | Office **public** key, its own machine key, encrypted service data | Checks the license, then decrypts and runs licensed services |

The idea in one sentence for the manager: *nothing on the client can create a license, every other kind of tampering is either blocked or recorded, and patching out the checks still leaves unpaid services encrypted.*

Related documents: [README](../README.md), [OFFLINE.md](OFFLINE.md), [SECURITY.md](SECURITY.md), [DEMO.md](DEMO.md).

## Architecture

The code is split into three Python packages. `common/` is shared, `office/` never leaves Innefu, and `client/` is what ships to the customer.

| Module | Side | Responsibility |
| --- | --- | --- |
| `common/license_format.py` | Both | The `License` and `ActivationRequest` models (Pydantic); signs and verifies the `INNEFU-LIC2.<payload>.<signature>` format |
| `common/crypto_utils.py` | Both | Thin wrappers: base64, SHA-256, HKDF, AES-256-GCM, and X25519 "sealing" to a public key |
| `common/watermark.py` | Both | Stamps results with a license tag + HMAC and a hidden zero-width tag; verifies and reveals them |
| `common/constants.py` | Both | Policy: 90-day default and 92-day maximum licenses, chunk size, which files the manifest covers |
| `office/keystore.py` | Office | Signing key, per-period service keys and the watermark master key, all passphrase-encrypted; `rotate_epoch` starts a new data period |
| `office/build_client.py` | Office | Encrypts each service's data in chunks for the current period; signs a manifest of every client file |
| `office/issuer.py` | Office | Turns an activation request into a signed, machine-bound, 90-day license for the current period |
| `office/registry.py` | Office | SQLAlchemy/SQLite record of licenses and audit reviews; hands out sequence numbers |
| `office/forensics.py` | Office | Traces leaked outputs to a license; reviews customers' audit reports |
| `office/cli.py` | Office | `init`, `build-client`, `issue`, `rotate-keys`, `trace`, `review-audit`, `list`, `inspect` |
| `client/fingerprint.py` | Client | Reads machine identifiers on Linux, Windows and macOS; hashes them |
| `client/machine_key.py` | Client | Creates the machine's X25519 key and stores it encrypted to the machine |
| `client/guard.py` | Client | **The core.** Runs every check in order; installs licenses; opens service data |
| `client/assets.py` | Client | Reads per-period service data one encrypted chunk at a time |
| `client/engine.py` | Client | The service logic, with a hidden second check and integrity spot check that quietly degrade output if the gate was bypassed |
| `client/consistency.py` | Client | The independent second opinion on the license |
| `client/state.py` | Client | Clock high-water mark in two HMAC-protected copies; chained audit log |
| `client/integrity.py` | Client | Verifies code, compiled modules and data against the office-signed manifest |
| `client/fileprotect.py` | Client | Read-only and immutable license file |
| `client/service.py` | Client | FastAPI service: `GET /license`, `POST /services/{feature}` (watermarked results) |
| `client/protect.py` | Client | `@licensed("ocr")` decorator to guard any Python function |
| `client/cli.py` | Client | `request`, `install`, `status`, `run`, `verify-code`, `audit`, `audit-report` |
| `scripts/build_release.py` | Office | Builds the compiled client release that customers receive |

The diagram below shows how a license moves between the two sides.

```mermaid
flowchart LR
  subgraph Office
    A["office init<br/>Ed25519 key + service AES keys"] --> B["office build-client<br/>encrypt service data, sign manifest"]
    B --> C["office issue<br/>seal service keys, sign license"]
  end
  subgraph Client["Customer VM (offline, root)"]
    D["Client package<br/>public key, manifest, encrypted data"] --> E["client request<br/>hashed IDs + machine public key"]
    F["install + check<br/>signature, machine, state, clock"] --> G["require(service)<br/>unseal key, decrypt data, run"]
  end
  B -- "client package, once (USB)" --> D
  E -- "activation_request.json" --> C
  C -- "license.lic" --> F
```

Three things cross the gap: the client package once, then the activation request in and the license out. None of them contains a secret.

## Cryptography used

Everything comes from Python's `cryptography` library and standard, well-reviewed primitives. Nothing is home-made.

| Primitive | What it does | Used for | Where |
| --- | --- | --- | --- |
| **Ed25519** signatures | Private key signs; public key only verifies | Signing licenses and the client code manifest | `office/keystore.py`, `common/license_format.py`, `client/integrity.py` |
| **X25519** key agreement | Two key pairs produce a shared secret | Sealing each service key so only one machine can open it | `common/crypto_utils.seal_to_public_key`, `client/machine_key.py` |
| **AES-256-GCM** | Encrypts and detects any change to the ciphertext | Service data files, sealed keys, the machine key file, the office key store | `common/crypto_utils.py` |
| **HKDF-SHA256** | Turns one secret into separate keys for separate jobs | Deriving the sealing key, the machine-key wrapping key, the state HMAC key and each license's watermark key | `common/crypto_utils.hkdf` |
| **HMAC-SHA256** | A keyed checksum: changes without the key are detected | State files, audit-log entries and output watermarks | `client/state.py` |
| **SHA-256** | Fingerprint of data | Hashing machine identifiers, client files and the installed license | `client/fingerprint.py`, `office/build_client.py` |
| **scrypt** | Slow, memory-hard passphrase-to-key function | Protecting the office key store with a passphrase | `office/keystore.py` |

Two key ideas:

- **Signatures prove origin.** The client holds only the Ed25519 public key. It can check licenses but can never create one, so reading the client's code or memory gives nobody the power to issue licenses.
- **Sealing binds data to a machine.** At activation the client creates an X25519 key pair and sends only the public half. The office encrypts each purchased service's key to that public key (an ephemeral X25519 exchange, HKDF, then AES-GCM). Only the machine's private key can reverse it.

## Lifecycle walkthrough

The samples below are real output from one run, trimmed for width.

### 1. `office init`: create the office keys (once)

`office/keystore.py::init_office` creates, in `office_data/`:

| File | Contents | Protection |
| --- | --- | --- |
| `office-2026.signing.pem` | Ed25519 private key | Encrypted with the office passphrase (PKCS#8) |
| `content_keys.enc` | One random 32-byte AES key per service (`ocr`, `gis`, `export`) | AES-GCM with a key derived from the passphrase by scrypt |
| `office.json` | Key ID (`kid`) and service list | Not secret |

It also writes the **public** key into the client, in `client/trusted_keys.py`:

```python
OFFICE_PUBLIC_KEYS = {
    "office-2026": "01e16762b9db134069381ab464dd7e2154b9fb5855f58010d6e351875ac189b8",
}
```

### 2. `office build-client`: prepare the client package

`office/build_client.py` does two things:

1. **Encrypts each service's data** (`office/assets_src/ocr.json` and so on) with that service's AES key for the current data period (E1, E2, ...) into `client/assets/ocr.enc`, as small chunks that are each encrypted separately and bound to their service, period and position. In a real product these would be models, rule sets or lookup tables.
2. **Signs a manifest**: SHA-256 of every `client/*.py`, `common/*.py` and `client/assets/*.enc` file, signed with the office private key into `client/manifest.json` + `client/manifest.sig`.

```json
"files": {
  "client/__init__.py": "eb98b7ee3ac34a93...",
  "client/assets/ocr.enc": "3eb48a08b1500d50...",
  "client/cli.py": "e62a5ba5cc5e129c...",
  ...
}
```

The `client/` and `common/` folders are then shipped to the customer once, without `office/` or `office_data/`.

### 3. `client request`: activation on the offline machine

`client/guard.py::create_request` reads the machine identifiers (`client/fingerprint.py`), picks the strongest as the **anchor**, creates the machine's X25519 key (`client/machine_key.py`), and writes `activation_request.json`:

```json
{
  "request_id": "51db803f1f424deca9bd4721467e54e8",
  "product": "innefu-analytics",
  "anchor": "machine_id",
  "components": {
    "machine_id": "d601cb6606640bb0...",
    "mac": "6870ad94035f2590...",
    "hostname": "fddce3747b2b133f..."
  },
  "machine_public_key": "UEhvP7shVyfU95N-Uj1wyfIgSm0iS2N7eADTPF1tsSg"
}
```

Every identifier is a salted SHA-256 hash; the raw values never leave the machine. On a Linux VM run as root, a fourth identifier, `product_uuid` (the hypervisor-assigned VM UUID), is added and becomes the anchor.

### 4. `office issue`: create the license

`office/issuer.py::issue_license`:

1. Rejects unknown products or services.
2. Takes the next **sequence number** for this machine from the registry.
3. For each purchased service, **seals** its AES key to the machine's public key, with the license ID and service name as context.
4. Builds the `License`, signs it with Ed25519, records it in `registry.db`, writes `license.lic`.

The license also carries its **data period** (`data_epoch`) and a per-license **watermark key**, sealed to the machine like the service keys. Licenses default to 90 days; the issuer refuses more than 92 unless the office passes `--allow-long`.

Decoded with `office inspect`:

```json
{
  "license_id": "LIC-20261211-B0DFF6",
  "seq": 1,
  "customer": "Demo Corp",
  "product": "innefu-analytics",
  "features": ["export", "ocr"],
  "issued_at": "2026-12-11T06:27:37Z",
  "expires_at": "2027-12-11T06:27:37Z",
  "grace_days": 15,
  "kid": "office-2026",
  "binding": {
    "anchor": "machine_id",
    "components": { "machine_id": "d601cb66...", "mac": "6870ad94...", "hostname": "fddce374..." },
    "threshold": 2,
    "machine_public_key": "UEhvP7sh..."
  },
  "asset_keys": {
    "export": { "eph": "ANAfsLEu...", "ct": "clqGa7Bl..." },
    "ocr":    { "eph": "in6wL4X7...", "ct": "Toki9zPk..." }
  }
}
```

There is no `gis` entry in `asset_keys`. That absence is what makes the unpaid service impossible to decrypt, whatever happens to the code.

### 5. `client install`: put the license in place

`client/guard.py::install` runs the full check against the new file, then also opens every sealed key to prove the license was made for **this** machine key. Only then does it:

- write `license.lic` into the license folder and make it read-only, plus `chattr +i` on Linux as root;
- save the state (latest time seen, highest sequence, SHA-256 of the installed license) in two HMAC-protected copies;
- append an `installed` entry to the audit log.

### 6. `check`: the gate before every use

`client/guard.py::check` runs these in order and stops at the first failure:

1. **Code integrity**: client files match the signed manifest (`client/integrity.py`).
2. **Signature**: Ed25519 over the license, with a trusted `kid`.
3. **Product** matches.
4. **Machine binding**: anchor hash equal, and at least `threshold` identifiers equal.
5. **Install record**: state and backup exist; the file's hash equals the pinned hash; the file is still read-only.
6. **State integrity**: both copies' HMACs valid; the audit chain is intact and still contains the entry the state recorded.
7. **Clock**: now is not before the issue date, nor more than 10 minutes before the latest time ever seen.
8. **Sequence**: not lower than the highest installed.
9. **Expiry**: before `expires_at` it is *active*; within `grace_days` after, *grace*; after that, blocked.

A pass updates the high-water mark. A failure is written to the audit log as `blocked` with the reason.

### 7. `require("ocr")`: run a service

`client/guard.py::require` runs `check`, confirms the service is in `features`, then `unlock`:

1. Decrypt the machine's X25519 private key from `machine.key`, using a key derived from the machine's own anchor identifier.
2. Open the sealed `ocr` key from the license.
3. Check that `client/assets/ocr.enc` is from the license's data period, then decrypt it one chunk at a time (AES-GCM), never the whole file at once.
4. Log a `service` audit entry and pass the data to the service (`client/engine.py`), which runs its own hidden checks (step 8).

The HTTP service (`client/service.py`) and the `@licensed` decorator (`client/protect.py`) both call this same function, so every entry point gets identical enforcement.

### 8. Inside the service: hidden checks and the watermark

`client/engine.py` processes the data chunk by chunk, then runs two checks the main gate does not know about:

- `client/consistency.py` re-reads and re-verifies the license by a separate code path (signature, service, dates);
- on the first call and every third call after, an integrity spot check re-hashes the code, in signed or compiled builds.

If either fails although the gate passed, the gate was bypassed. The service does not crash at an obvious line: it returns an empty result and logs `tamper_suspected`.

Every result is then stamped by `common/watermark.py`: a `license_tag`, an `output_mac` (HMAC with the license's watermark key) and the license ID hidden in zero-width characters inside the report text. `office trace` re-derives the key from the watermark master key, names the license and customer, and says whether the result was edited.

### 9. Renewal: new data period and audit review

1. The client exports `audit_report.json` (`client audit-report`) and sends it with the renewal request.
2. `office review-audit` checks the chain, backwards clock jumps, blocked and `tamper_suspected` events, and that the log continues from the last reviewed report.
3. When the data changes, `office rotate-keys` starts a new period with fresh keys, `build-client` encrypts the updated data, and renewals are issued for the new period. The update and the renewal cross the gap together. An old license cannot open the new data.

## The anti-tampering layers

Seventeen layers protect the client. Layers 1 to 10 were the first round; layers 11 to 17, added in the second round, limit what a successful bypass is worth. Each targets a different attack, so beating the system means beating all of them together, not one.

| # | Layer | Stops | Code | Demo attack |
| --- | --- | --- | --- | --- |
| 1 | Ed25519 license signature | Forged or edited licenses | `common/license_format.verify_license` | 2 |
| 2 | Machine binding | Copying to another machine or a cloned VM | `client/guard._open`, `client/fingerprint.py` | 3 |
| 3 | Sealed service keys + encrypted data | Using unpaid services, even with patched code | `client/guard.unlock`, `office/issuer.py` | 1, 10 |
| 4 | Machine key bound to the machine | Moving the machine key file elsewhere | `client/machine_key.py` | (tests) |
| 5 | Signed code manifest | Editing client code; planting modules | `client/integrity.py` | 9, 11 |
| 6 | Immutable, pinned license file | Overwriting the license, even with another genuine one | `client/fileprotect.py`, `guard.check` | 5 |
| 7 | HMAC-protected state in two places | Editing or deleting local records | `client/state.py` | 6, 7 |
| 8 | Clock-rollback detection | Setting the date back to stretch a license | `guard._evaluate`, `guard._prior` | 4 |
| 9 | Chained audit log | Hiding activity; truncating history | `client/state.py` | 8 |
| 10 | Sequence numbers | Reinstalling an older, better license | `guard._evaluate`, `office/registry.py` | 12 |

### Layer 1: Ed25519 signature

**How:** the office signs the exact payload bytes; the client verifies with the public key in `client/trusted_keys.py`. The `kid` picks the key, so keys can be rotated.

**Stops:** any change to any field (services, dates, machine binding, sealed keys) and any license made without the office key.

**Remains:** nothing within the license itself. Security rests on keeping the private key secret.

### Layer 2: Machine binding

**How:** the license lists hashes of the machine's identifiers. The **anchor** (the VM product UUID on Linux as root, otherwise the OS machine ID) must match exactly. In total, all identifiers but one must match (`threshold`), so replacing a network card does not lock out a customer.

**Stops:** running the license on another machine or a cloned VM that gets a new UUID.

**Remains:** root can change `/etc/machine-id` or set a VM's UUID to imitate the licensed machine. Hardware binding (TPM or dongle) closes this.

### Layer 3: Sealed service keys and encrypted data (the most important)

**How:** each service's data ships encrypted under its own AES key. The license contains only the keys for purchased services, each sealed to this machine's X25519 key. `unlock` must open the sealed key and decrypt the data before the service can do anything.

**Stops:** using a service that was not purchased **even if every check in the code is deleted**, because the key is simply not in the license. Demo attack 10 removes the checks and still fails.

**Remains:** on a licensed machine, during the license period, root can extract the decrypted data of *purchased* services from memory and keep using it after expiry. Short license periods with key changes at renewal limit this.

### Layer 4: Machine key bound to the machine

**How:** `machine.key` is encrypted with a key derived (HKDF) from the machine's raw anchor value, which never leaves the machine.

**Stops:** copying the license folder to another machine and opening the service keys there.

**Remains:** root on the licensed machine can read the anchor and decrypt the key. A TPM would hold this key in hardware.

### Layer 5: Signed code manifest

**How:** the office signs SHA-256 hashes of every client and shared code file and every encrypted data file. Before each check the client recomputes them, and refuses any extra `.py` file in those folders.

**Stops:** patching `guard.py` to skip a check, replacing encrypted data files, or dropping a malicious module beside the code.

**Remains:** the integrity check runs in the code it protects, so an attacker who also patches `integrity.py` gets past it, but layer 3 still holds. Compiled builds (Nuitka or Cython) make patching much harder.

### Layer 6: Immutable, pinned license file

**How:** three levels. The signature makes edits detectable. `install` makes the file read-only and, on Linux as root, sets `chattr +i` so even root cannot modify or delete it without first running `chattr -i`. The SHA-256 of the installed license is pinned in the state, and `check` refuses if the file has changed or become writable.

**Stops:** swapping in a different license, even a genuine one (for example, a trial license with more services), without going through `install`, which re-runs every check.

**Remains:** root can remove the flag, but any change is still detected through the pin and the read-only check.

### Layer 7: HMAC-protected state in two places

**How:** the state (latest time seen, highest sequence, pinned hash, latest audit entry) is stored as `state.json` in the license folder and as `.innefu-hwm` in a second folder. Each copy carries an HMAC keyed from the machine anchor.

**Stops:** hand-editing the state to erase clock history; deleting one copy to reset protection.

**Remains:** root who reverse-engineers the key derivation can write a consistent fake state. Deleting state, backup and audit log together resets clock protection to the license issue date.

### Layer 8: Clock-rollback detection

**How:** with no time server, the client compares "now" with four sources: the license issue date, the high-water mark in both state copies, the latest audit-log entry, and the modification times of its own files. Going back more than 10 minutes (`CLOCK_TOLERANCE`) blocks.

**Stops:** setting the date back to keep an expired license alive.

**Remains:** an attacker can freeze the clock before the first install, or wipe all records (see layer 7). A dongle with its own clock closes this.

### Layer 9: Chained audit log

**How:** every install, service use and blocked attempt is a line in `audit.log`. Each line contains an HMAC over its content plus the previous line's HMAC, so lines cannot be edited, reordered or removed from the middle. The state records the latest entry, so cutting lines off the end is also caught.

**Stops:** hiding tampering attempts. Even failed attacks leave evidence, which supports contract audits.

**Remains:** the same key-derivation caveat as layer 7.

### Layer 10: Sequence numbers

**How:** the office registry numbers licenses per machine. The client remembers the highest number installed and refuses lower ones.

**Stops:** reinstalling an older license that had more services or a different date after a renewal or downgrade.

**Remains:** nothing while the state survives.

### Second round: layers 11 to 17

| # | Layer | Limits | Code | Demo |
| --- | --- | --- | --- | --- |
| 11 | Compiled release | Reading and patching the code | `scripts/build_release.py` | Build step |
| 12 | Short licenses | How long any bypass pays off | `office/issuer.py`, `common/constants.py` | Attack 13 |
| 13 | New data keys each period | Value of data copied out of memory | `office/keystore.rotate_epoch`, `client/assets.py` | Attack 14 |
| 14 | Chunked decryption | How much one memory dump captures | `office/build_client.py`, `client/assets.py` | Tests |
| 15 | Hidden second checks, quiet degradation | Patching out the main gate | `client/consistency.py`, `client/engine.py` | Attack 15 |
| 16 | Watermarked outputs | Leaking or reselling results unnoticed | `common/watermark.py`, `office/forensics.py` | Office check A |
| 17 | Audit review at renewal | Hiding misuse between renewals | `client/cli.py audit-report`, `office/forensics.py` | Office check B |

### Layer 11: Compiled release

**How:** `scripts/build_release.py` copies `client/` and `common/`, compiles every module except package `__init__` files to native extensions with Cython, deletes the `.py` sources, and signs a manifest of the compiled files. The integrity check also refuses any unsigned `.so`, `.pyd` or `.pyc` file.

**Limits:** editing a text file becomes reverse-engineering a native binary.

**Remains:** Cython output still mirrors the Python structure and calls the Python runtime, so an expert can hook or patch it. Builds are per OS and Python version.

### Layer 12: Short licenses

**How:** licenses default to 90 days. The issuer refuses more than 92 days unless `--allow-long` is given.

**Limits:** whatever a bypass gains, it gains for one quarter, after which renewal (and layers 13 and 17) come into play.

**Remains:** more renewals to carry across the air gap.

### Layer 13: New data keys each period

**How:** `office rotate-keys` starts a new data period (E1, E2, ...) with fresh service keys. `build-client` encrypts the updated data under them, and only licenses issued for that period carry those keys. The data file names its period; a license for another period is refused.

**Limits:** data or keys extracted during one period do not open the next period's data. For an intelligence product, where value lies in current models, rules and watch-lists, extracted copies go stale.

**Remains:** static data that never changes stays valuable once extracted; a customer who refuses updates keeps the old period's data.

### Layer 14: Chunked decryption

**How:** each service's data is encrypted in small chunks, each bound to its service, period and position (so chunks cannot be swapped, reordered or dropped). The service decrypts one chunk at a time and discards it.

**Limits:** a memory dump at any moment shows a fragment of the data.

**Remains:** the content key that opens all chunks is in memory during the call; Python cannot reliably wipe memory.

### Layer 15: Hidden second checks and quiet degradation

**How:** deep in the service code, `client/consistency.py` re-verifies the license by a separate code path, and an integrity spot check runs on the first and every third call. If they disagree with the main gate, the result is emptied and `tamper_suspected` is logged.

**Limits:** patching one obvious check is no longer enough, and the attacker gets no clear error pointing at the next check.

**Remains:** all checks run in the same process; with enough effort each can be found. Every `tamper_suspected` event must be investigated before acting.

### Layer 16: Watermarked outputs

**How:** every result carries a `license_tag`, an `output_mac` (HMAC with a per-license key only the office can re-derive) and the license ID hidden in zero-width characters inside the report text. `office trace` identifies the license and customer and detects edits.

**Limits:** leaked or resold results become traceable evidence for the contract.

**Remains:** watermarks can be stripped by retyping. This is forensics and deterrence, not prevention.

### Layer 17: Audit review at renewal

**How:** `client audit-report` exports the chained log; `office review-audit` checks the chain, backwards clock jumps, blocked and tamper events, and that the log continues from the last reviewed report (stored in the registry).

**Limits:** wiping or replacing the log between renewals is caught at the office, even if the machine accepted it.

**Remains:** the report is produced by the customer's machine; a skilled root user could forge a consistent log.

### Why the layers work together

To use an unpaid service or a future period's data, an attacker has to defeat layers 3 and 13, which no code change achieves: the keys are simply not on the machine. To stretch a paid license, they must reverse-engineer compiled code (11), get past the gate and the hidden checks (5, 15), keep the state, clock and log consistent (6 to 9), and it only pays off for one 90-day period (12) while their outputs stay traceable (16) and their log is reviewed at renewal (17). Each step is possible for an expert with root, but together they take real effort for a small, short gain.

## Files on the client at runtime

The license folder and the backup folder are chosen in `client/paths.py::default_paths`. The environment variables `INNEFU_LICENSE_HOME` and `INNEFU_LICENSE_BACKUP` override both (the demo and tests use this).

| System | License folder | Backup folder |
| --- | --- | --- |
| Linux, as root | `/var/lib/innefu-license` | `/var/cache/innefu` |
| Windows | `%LOCALAPPDATA%\InnefuLicense` | `%APPDATA%\Innefu\cache` |
| Linux or macOS, normal user | `~/.innefu-license` | `~/.cache/innefu` |

| File | Purpose | Protection |
| --- | --- | --- |
| `license.lic` | The installed license key | Signature; read-only; `chattr +i` on Linux root; hash pinned |
| `state.json` | Latest time seen, highest sequence, pinned hash, latest audit entry | HMAC |
| `.innefu-hwm` (backup folder) | Second copy of the state | HMAC |
| `audit.log` | Every install, service use and blocked attempt | Chained HMAC |
| `machine.key` | This machine's X25519 private key | AES-GCM with a key derived from the machine anchor |

Shipped with the client code (`client/`):

| File | Purpose |
| --- | --- |
| `trusted_keys.py` | Office public key(s) |
| `assets/*.enc` | Encrypted service data |
| `manifest.json` + `manifest.sig` | Office-signed hashes of every client file |

A real state entry (the body is HMAC-protected):

```json
{"audit_head": "1409eb05...", "installed_sha256": "ce96d3d6...", "last_seen": "2026-12-11T06:27:38+00:00", "license_id": "LIC-20261211-B0DFF6", "max_seq": 1}
```

Two real audit lines, showing the chain (`prev` = previous line's `mac`):

```json
{"ts": "2026-12-11T06:27:37", "event": "installed", "detail": "LIC-20261211-B0DFF6 seq 1", "prev": "genesis", "mac": "75b08938..."}
{"ts": "2026-12-11T06:27:38", "event": "service", "detail": "ocr", "prev": "75b08938...", "mac": "1409eb05..."}
```

## Remaining drawbacks and roadmap

After both rounds, an expert with root can still, with real reverse-engineering effort, keep using **services they paid for** on more machines or for longer, **within the current data period**. They cannot unlock unpaid services or future data, because those keys never reach the machine. Saying this plainly in the presentation adds credibility.

### Ways root can still get around it

| Route | What it still gains | Why the measures only limit it |
| --- | --- | --- |
| Reverse-engineer the compiled modules and patch them | Paid services after expiry | Cython output mirrors the Python structure and calls the Python runtime; experts can hook or patch it, though it takes far longer than editing `.py` files |
| Capture a content key from memory while a paid service runs | All of that service's data for the current period | Chunking shows one fragment at a time, but the key that opens all chunks is in memory; Python cannot reliably wipe memory |
| Refuse updates and keep the old period's data with a patched client | Old data beyond expiry | Rotation only helps when the data really changes each period |
| Replace the trusted public key and sign their own licenses | New dates for already-paid services | Forged licenses carry no office content keys, so no unpaid service and no new period's data opens |
| Fake machine identifiers on a clone | Extra copies within the period | No hardware anchor: identifiers are ordinary OS values |
| Freeze the clock and wipe all state, backup and log files together | More time within the period | Caught only at the next audit review (log continuity), not on the machine |
| Strip watermarks by retyping or dropping fields | Untraceable copies | Watermarks are forensics and deterrence, not prevention |
| Forge a consistent audit log | A clean audit review | The log's HMAC key comes from identifiers root can read |

### Costs of the measures

- **Operations:** 90-day licenses and per-period data updates mean more renewals and more media carried across the air gap.
- **Builds:** compiled releases are per OS, CPU and Python version, need a C compiler (Visual Studio Build Tools on Windows) and are harder to debug on site.
- **False positives:** quiet degradation fires only when the gate passed but the second check disagrees, which normally means patched code, but each event should be investigated before acting.
- **Process:** audit reviews need the customer's cooperation at every renewal.
- **Testing:** so far tested on Linux only; Windows and the target VM still need a full run.

### What removes the remaining risk

| Remaining risk | Hardware fix | Architectural fix |
| --- | --- | --- |
| Keys and data readable in memory | Decrypt inside a dongle that also runs the core logic | Sealed appliance: the customer never has root |
| Identity spoofing and clones | TPM or dongle binding | Sealed appliance |
| Clock games | Dongle with a real-time clock | Sealed appliance with TPM-backed time checks |
| Binary patching and key replacement | Measured boot with TPM-sealed keys | Sealed appliance with Secure Boot and a read-only system |

The license format, signatures, data periods and watermarks stay the same in every option: a TPM, a dongle or an appliance replaces only where the keys and the clock live, and who holds root.

## Presenting it

### A 2-minute pitch

1. **Problem.** Our customers run fully offline, and their admins have root on the VM. We need licenses they cannot forge, copy, stretch or bypass.
2. **Core idea.** The office signs licenses with a private key that never leaves Innefu. The client checks them with a public key, which can verify but never create. So the client can check everything offline and still cannot make a license.
3. **Machine-bound.** Each license is tied to one machine's identifiers and its own machine key, so a copied license or cloned VM fails.
4. **Encrypted services.** Each service's data is encrypted, and the license carries only the keys for services that were paid for. Even if someone removes every check from the code, an unpaid service stays locked. That is the strongest guarantee in the system.
5. **Tamper detection.** Signed code, an immutable license file, tamper-evident state, clock-rollback detection and an audit log catch edits, swaps and history-wiping. A compiled release, 90-day licenses, new data keys each period and hidden second checks limit what any successful bypass is worth; watermarked outputs and audit reviews make misuse traceable.
6. **Proof.** Run `python scripts/demo.py` with Wi-Fi off: 15 attacks blocked and 2 office checks passed. 35 automated tests.
7. **Honest limits and next step.** An expert with root could still stretch services they paid for, within one 90-day data period. A TPM or dongle, or a sealed appliance where the customer has no root, closes that gap and plugs into this same design.

### Questions to expect

| Question | Answer |
| --- | --- |
| Why not one secret key in the client, like a password? | Anyone who reads the client could then make licenses. A public key can only check. |
| Can root not just patch the Python? | The release is compiled, patching is detected by the signed manifest, and hidden second checks degrade the output if the main gate is bypassed (demo attack 15). Even a complete patch cannot decrypt an unpaid service or the next period's data, because those keys are not in the license (attacks 10 and 14). |
| What if the customer copies the VM? | The clone has a different VM UUID, so the machine binding fails (demo attack 3). |
| What if they change the date? | Detected from four independent time records (demo attack 4). |
| How does renewal work offline? | The office issues a new file with a later expiry and higher sequence number; the old one can no longer be installed (demo attack 12). |
| What if a network card is replaced? | One changed identifier is tolerated automatically; the anchor (VM UUID or machine ID) must still match. |
| What if the server is replaced? | New activation request, new license; the registry records the move. |
| Where do email and SMS fit? | On the office side only (expiry reminders, approval codes). The client never contacts anything. |
| How does this relate to the dongle plan? | This is the software layer. A dongle or TPM can later hold the machine key and a trusted clock, closing the remaining gaps without changing the license format. |
| Is it production-ready? | No, it is a PoC. Production needs Windows and target-VM testing, an office UI, a security review, and a decision on TPM, dongle or sealed appliance. |

## Code map and reading order

Read in this order to understand the system in about an hour:

1. `common/license_format.py`: what a license is and how it is signed and verified (about 100 lines).
2. `office/issuer.py`: how a request becomes a license, including sealing the service keys.
3. `client/guard.py`: the heart of the client. The docstring at the top lists every check; `check`, `install` and `unlock` implement them.
4. `client/fingerprint.py` and `client/machine_key.py`: how the machine is identified and how its key is protected.
5. `client/state.py`: the high-water mark and the chained audit log.
6. `client/integrity.py` and `office/build_client.py`: the signed code manifest, from both sides.
7. `client/service.py`: how a real HTTP service uses `guard.require`.
8. `scripts/demo.py` and `tests/test_guard.py`: each attack, written as code. A test name says what it proves, for example `test_patched_client_still_cannot_decrypt_unlicensed_service`.

Second-round additions to read after that: `client/assets.py` (chunked, per-period data), `client/engine.py` with `client/consistency.py` (hidden checks), `common/watermark.py` with `office/forensics.py` (tracing and audit review), `office/keystore.rotate_epoch` (data periods) and `scripts/build_release.py` (compiled release). `tests/test_hardening.py` shows each one in action.

| More commands | What they show |
| --- | --- |
| `python scripts/build_release.py` | The compiled client release customers receive |
| `python -m office.cli trace result.json` | Which license produced a result, and whether it was edited |
| `python -m client.cli audit-report` then `python -m office.cli review-audit audit_report.json` | The renewal-time audit review |
| `python -m office.cli rotate-keys` | Starting a new data period |

| Command | What it shows |
| --- | --- |
| `python -m pytest -q` | 35 tests: normal use, every attack, both hardening rounds, office side, HTTP service, full command-line flow |
| `python scripts/demo.py` | The whole story plus 15 attacks and 2 office checks, in a temporary copy |
| `python -m office.cli inspect license.lic` | The decoded contents of any license |
| `python -m client.cli audit` | The audit log, with its chain verified |
| `uvicorn client.service:app` then `/docs` | The licensed HTTP service in a browser |

The other documents: [README](../README.md), [OFFLINE.md](OFFLINE.md), [SECURITY.md](SECURITY.md) and [DEMO.md](DEMO.md).
