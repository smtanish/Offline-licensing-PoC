# Security design: a customer with root on the VM

## Threat model

The attacker is the customer's own administrator. They have root on the VM, can read and edit
every file, change the clock, clone the VM, edit or replace our Python code, and run their own
scripts. They want to use services they did not buy, keep using an expired license, or run one
license on several machines.

**Principle:** nothing on the client can create a license (only the office's private key can),
and every other kind of tampering is either **blocked** or **detected**.

## 1. Defences and what each one stops

| # | Attack | Defence | Where | Demo |
|---|---|---|---|---|
| 1 | Write or edit a license (add services, extend expiry) | Ed25519 signature over the whole license | `common/license_format.py` | Attack 2 |
| 2 | Use a service that was not purchased | Feature list checked on every call | `client/guard.py` | Attack 1 |
| 3 | Copy the license to another machine or cloned VM | Binding to hashed machine identifiers. The anchor (VM product UUID, or machine-id) must match, and all but one identifier in total | `client/fingerprint.py`, `guard.py` | Attack 3 |
| 4 | Set the clock back to stretch the license | Issue-date check, high-water mark in two HMAC-protected copies, audit-log times, file times | `client/state.py`, `guard.py` | Attack 4 |
| 5 | Overwrite the installed license (even with another genuine one) | File is read-only and immutable; its SHA-256 is pinned in the state at install | `client/fileprotect.py`, `guard.py` | Attack 5 |
| 6 | Edit the state to erase clock history or sequence | HMAC on each state copy | `client/state.py` | Attack 6 |
| 7 | Delete the state to start fresh | Missing state or backup copy blocks the check; the audit log records earlier installs | `guard.py` | Attack 7 |
| 8 | Edit or truncate the audit log | Each entry chains an HMAC to the one before; the state records the latest entry | `client/state.py` | Attack 8 |
| 9 | Patch the code to skip a check | Office-signed manifest of SHA-256 hashes of every client file, checked before every use | `client/integrity.py` | Attack 9 |
| 10 | Patch the code AND the integrity check | Service data is encrypted; the key exists only inside a license that includes that service, sealed to this machine | `guard.unlock`, `machine_key.py` | Attack 10 |
| 11 | Drop an extra module next to the code | Any `.py` file not in the signed manifest blocks the client | `client/integrity.py` | Attack 11 |
| 12 | Reinstall an older license with more services | Sequence number per machine; a lower one is refused | `guard.py` | Attack 12 |

Every blocked attempt is written to the audit log with its reason and time.

## 2. Keys and where they live

| Key | Where | Who can use it |
|---|---|---|
| Ed25519 private signing key | `office_data/<kid>.signing.pem`, encrypted with a passphrase | Office only |
| Per-service AES-256 content keys | `office_data/content_keys.enc`, encrypted (scrypt + AES-GCM) | Office only |
| Ed25519 public key | `client/trusted_keys.py`, inside the signed client code | Anyone (verify only) |
| Machine X25519 key | `<license home>/machine.key`, encrypted with a key derived from the machine anchor | That machine |

The `kid` (key ID) in every license lets the office rotate keys: new client builds trust old and
new public keys, and new licenses use the new key.

## 3. The license file is immutable

Immutability works at three levels:

1. **Cryptographic:** the signature covers every byte. An edited license is rejected wherever it is used.
2. **File system:** `install` makes the file read-only. On Linux as root it also sets the
   immutable attribute (`chattr +i`). Then not even root can modify, rename or delete it without
   first running `chattr -i`. `lsattr` shows the `i` flag. `check` also refuses if the file has become writable.
3. **Pinning:** the SHA-256 of the installed license is stored in the HMAC-protected state. The
   only accepted way to change the license is `client.cli install`, which re-runs every check and
   refuses older sequence numbers.

## 4. What a determined root user can still do

Being honest about these makes the PoC credible:

- **Read our code and re-derive local secrets.** The state HMAC key and machine-key wrapping key
  come from machine identifiers that root can read. A skilled attacker could rewrite state
  consistently. This raises the effort; it is not a guarantee.
- **Patch the Python in memory or replace the interpreter.** Integrity checks run inside the
  same process an attacker controls.
- **Fake machine identifiers** (edit `/etc/machine-id`, set a VM UUID) to run on a clone.
- **Keep using the decrypted data after expiry** once extracted from memory on a licensed machine.
- **Delete all state, backup and audit files together.** This resets clock protection to the
  license issue date only.

## 5. What would close those gaps

| Gap | Stronger measure |
|---|---|
| Readable Python code | Ship compiled code (Nuitka or Cython), optionally obfuscated (PyArmor); keep the integrity check |
| Local secrets readable by root | Keep the machine key in a TPM or a licensing dongle, so it cannot be copied |
| Clock tampering | Dongle with its own real-time clock, or usage-count limits instead of dates |
| Data usable after expiry | Short license periods (monthly or quarterly), so each renewal can change keys; or decrypt inside a dongle |
| Faked identifiers / clones | Bind to TPM or dongle hardware |
| Everything | Contracts, audits of the audit log, and on-site checks: the legal layer |

## 6. Deployment hardening on a Linux VM

`deploy/innefu-client.service` runs the service under systemd with `ProtectSystem=strict`,
read-only code, write access only to the license folders, and `NoNewPrivileges`. This stops other
software, or a compromised service, from tampering. It does not stop the VM's root user, who can
edit the unit file.
