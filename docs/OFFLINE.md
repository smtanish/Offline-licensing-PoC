# How it works completely offline

Nothing in the client contacts a server, ever. Every decision is made from files already on the
machine and the office public key built into the client code.

## What each step needs

| Step | Where | Needs a network? | What travels |
|---|---|---|---|
| `office init` | Office | No | Nothing. Creates the private signing key and per-service keys in `office_data/`, and writes the **public** key into `client/trusted_keys.py`. |
| `office build-client` | Office | No | Nothing. Encrypts each service's data and signs a manifest of the client code. The client folder is then shipped once (installer, USB). |
| `client request` | Client | No | `activation_request.json` goes to the office (USB or approved email). It contains only **hashes** of machine identifiers and a machine **public** key. |
| `office issue` | Office | No | `license.lic` comes back the same way. It is signed, and useless on any other machine. |
| `client install` / `status` / `run` | Client | No | Nothing. |
| Renewal | Both | No | A new `license.lic` with a higher sequence number and later expiry. |

## Why a signature makes offline verification possible

The office signs the license with its **Ed25519 private key**. The client holds only the
matching **public key**. A public key can check a signature but cannot create one, so:

- the client needs no secret and no connection to verify a license;
- reading the client's code or memory never gives anyone the power to issue licenses;
- changing even one character of the license breaks the signature.

## Telling the time without a time server

Expiry needs the current date, and offline there is no trusted clock. The client protects itself by:

1. rejecting any time earlier than the license's issue date;
2. keeping a **high-water mark**: the latest time it has ever seen, stored in two places and in
   the audit log, each protected by an HMAC. A clock that goes backwards by more than 10 minutes
   is rejected;
3. comparing with the modification times of its own files, which carry real past timestamps.

## Why the service data is encrypted

Each service (`ocr`, `gis`, `export`) ships with its data encrypted under a per-service key.
The license carries each purchased service's key, **sealed to this machine's private key**
(X25519 + AES-256-GCM). So:

- a service that was not purchased cannot be decrypted, even if someone deletes the check from the code;
- a license copied to another machine cannot be unsealed there.

In a real product the encrypted data would be the valuable part: models, rule sets, lookup tables.
