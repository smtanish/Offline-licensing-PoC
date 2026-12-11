# Security design: a customer with root on the VM

## Threat model

The attacker is the customer's own administrator. They have root on the VM, can read and edit
every file, change the clock, clone the VM, edit or replace our code, read process memory, and run
their own scripts. They want to use services they did not buy, keep using an expired license, or
run one license on several machines.

**Principle:** nothing on the client can create a license that unlocks service data (only the
office holds those keys). Every other kind of tampering is **blocked**, **detected**, made
**traceable**, or limited to **one short period**.

## 1. The protection layers

| # | Attack | Defence | Where | Demo |
|---|---|---|---|---|
| 1 | Write or edit a license | Ed25519 signature over the whole license | `common/license_format.py` | Attack 2 |
| 2 | Use a service that was not purchased | Feature list checked on every call | `client/guard.py` | Attack 1 |
| 3 | Copy the license to another machine or cloned VM | Binding to hashed machine identifiers: the anchor (VM product UUID, or machine-id) must match, and all but one identifier in total | `client/fingerprint.py`, `guard.py` | Attack 3 |
| 4 | Set the clock back | Issue-date check, high-water mark in two HMAC-protected copies, audit-log times, file times | `client/state.py`, `guard.py` | Attack 4 |
| 5 | Overwrite the installed license (even with another genuine one) | Read-only + `chattr +i`; SHA-256 pinned at install | `client/fileprotect.py`, `guard.py` | Attack 5 |
| 6 | Edit the state to erase clock history | HMAC on each state copy | `client/state.py` | Attack 6 |
| 7 | Delete the state to start fresh | Missing state or backup blocks the check | `guard.py` | Attack 7 |
| 8 | Edit or truncate the audit log | HMAC chain; state records the latest entry | `client/state.py` | Attack 8 |
| 9 | Patch the code to skip a check | Office-signed manifest of every source, compiled module and data file | `client/integrity.py` | Attack 9 |
| 10 | Patch the code AND the integrity check | Service data is encrypted; its key exists only in a license that includes that service, sealed to this machine | `guard.open_service`, `client/assets.py` | Attack 10 |
| 11 | Drop an extra module, compiled module or bytecode file | Any unsigned `.py`, `.so`, `.pyd` or `.pyc` in the code folders blocks the client | `client/integrity.py` | Attack 11 |
| 12 | Reinstall an older license | Sequence number per machine | `guard.py` | Attack 12 |
| 13 | Read and patch the Python source | **Compiled release**: every module except package `__init__` files is compiled to native code with Cython; no `.py` logic ships | `scripts/build_release.py` | build step |
| 14 | Stretch a bypass over a long time | **Short licenses**: 90 days by default, more than 92 refused unless `--allow-long` | `office/issuer.py` | Attack 13 |
| 15 | Keep using data copied out of memory | **New keys every data period**: `rotate-keys` starts a period; updated data is encrypted under new keys that only renewals carry | `office/keystore.py`, `client/assets.py` | Attack 14 |
| 16 | Dump all service data from memory at once | **Chunked decryption**: data is encrypted in small chunks, each bound to service, period and position; one chunk is decrypted at a time | `office/build_client.py`, `client/assets.py` | tests |
| 17 | Bypass the main gate in code | **Spread, delayed checks**: an independent second check and an integrity spot check run deep in the service code; on failure the output silently degrades and `tamper_suspected` is logged | `client/consistency.py`, `client/engine.py` | Attack 15 |
| 18 | Leak or resell results | **Watermarked outputs**: a visible license tag + HMAC (only the office can verify) and a hidden zero-width tag in report text | `common/watermark.py`, `office/forensics.py` | Office check A |
| 19 | Hide misuse between renewals | **Audit review**: the client exports its audit log; the office checks the chain, clock jumps, blocked and tamper events, and continuity with the last review | `client/cli.py audit-report`, `office/forensics.py` | Office check B |

## 2. Keys and where they live

| Key | Where | Who can use it |
|---|---|---|
| Ed25519 private signing key | `office_data/<kid>.signing.pem`, passphrase-encrypted | Office only |
| Per-period, per-service AES-256 keys | `office_data/content_keys.enc` (scrypt + AES-GCM) | Office only |
| Watermark master key | Same file; per-license keys are derived from it with HKDF | Office only |
| Ed25519 public key | `client/trusted_keys` (compiled in a release) | Anyone (verify only) |
| Machine X25519 key | `<license home>/machine.key`, encrypted with a key derived from the machine anchor | That machine |

## 3. The license file is immutable

1. **Cryptographic:** the signature covers every byte.
2. **File system:** read-only, plus `chattr +i` on Linux as root, so even root must run `chattr -i` first.
3. **Pinning:** the installed license's SHA-256 is in the HMAC-protected state; the only accepted
   change is `client.cli install`, which re-runs every check.

## 4. Ways root can still get around it

| # | Route | What it still gains | Why the new measures only limit it |
|---|---|---|---|
| A | **Reverse-engineer the compiled modules** and patch them | Paid services after expiry | Cython output is native code but still mirrors the Python structure and calls into the Python runtime; skilled reversers can hook or patch it. It takes far more time than editing `.py` files. |
| B | **Capture a content key from memory** while a paid service runs | All of that service's data **for the current period** | Chunking means a dump shows one chunk of data, but the key that opens every chunk is in memory during the call. Python cannot reliably wipe memory. |
| C | **Refuse updates and keep the old period's data** with a patched client | Old data beyond expiry | Rotation only helps when the data really changes each period. Static models or rule sets stay valuable forever once extracted. |
| D | **Replace the trusted public key** and sign their own licenses | New dates for already-paid services | Forged licenses carry no office content keys, so no unpaid service and no new period's data opens. |
| E | **Fake machine identifiers** on a clone | Extra copies within the period | No hardware anchor; identifiers are ordinary OS values. |
| F | **Freeze the clock and wipe all state, backup and audit files** before each run | Time within the period | Detected at the next audit review (log continuity), not on the machine. |
| G | **Strip watermarks** (retype text, drop the stamp fields) | Untraceable copies | Watermarks are forensics and deterrence, not prevention. |
| H | **Forge a consistent audit log** | A clean audit review | The HMAC key comes from machine identifiers root can read. |

Summary: an expert with root can still keep using **services they paid for**, on more machines or
for longer, **within the limits of the current data period**. They cannot unlock unpaid services or
future data. Removing this residual risk needs the secret, or the root access, to be out of their
reach: a TPM or dongle, or a sealed appliance (section 6).

## 5. Costs of the new measures

- **Operations:** 90-day licenses and per-period data updates mean more renewals and more media
  carried across the air gap. A late renewal hits the grace period sooner.
- **Builds:** compiled releases are per OS, CPU and Python version, need a C compiler (MSVC Build
  Tools on Windows), and are harder to debug at customer sites.
- **False positives:** quiet degradation must never trigger for honest customers. It only fires
  when the main gate passed but the second opinion disagrees, which normally means patched code;
  still, every such event should be investigated before acting on it.
- **Audit reviews** need the customer's cooperation and a process at renewal time.

## 6. What removes the residual risk

| Residual | Hardware fix | Architectural fix |
|---|---|---|
| Keys and data readable in memory (B, C) | Decrypt inside a dongle that also runs the core logic | Sealed appliance: customer never has root |
| Identity spoofing (E) | TPM or dongle binding | Sealed appliance |
| Clock games (F) | Dongle real-time clock | Sealed appliance with TPM-backed time checks |
| Binary patching (A, D) | Measured boot with TPM-sealed keys | Sealed appliance with Secure Boot |

## 7. Deployment hardening on a Linux VM

`deploy/innefu-client.service` runs the service under systemd with `ProtectSystem=strict`,
read-only code, write access only to the license folders, and `NoNewPrivileges`. This protects
against other processes, not against the VM's root user.
