# How it works completely offline

Nothing in the client contacts a server, ever. Every decision is made from files already on the
machine and the office public key built into the client.

## What each step needs

| Step | Where | Needs a network? | What travels |
|---|---|---|---|
| `office init` | Office | No | Nothing. Creates the signing key, the service keys for data period E1 and the watermark master key in `office_data/`, and writes the **public** key into `client/trusted_keys.py`. |
| `office build-client` | Office | No | Nothing. Encrypts each service's data in chunks for the current period and signs a manifest of the client. The client folder (or compiled release) is shipped once. |
| `client request` | Client | No | `activation_request.json` goes to the office (USB or approved email): only **hashes** of machine identifiers and a machine **public** key. |
| `office issue` | Office | No | `license.lic` comes back. It is signed, valid 90 days, bound to the machine and to one data period. |
| `client install` / `status` / `run` | Client | No | Nothing. Results are written as watermarked files. |
| `client audit-report` | Client | No | `audit_report.json` goes to the office with the renewal request. |
| `office rotate-keys` + `build-client` | Office | No | Each new data period: an update (new encrypted data + manifest) and renewed licenses are carried in together. |

## Why a signature makes offline verification possible

The office signs the license with its **Ed25519 private key**. The client holds only the matching
**public key**, which can check a signature but cannot create one. So the client needs no secret
and no connection, and changing one character of the license breaks it.

## Telling the time without a time server

1. Reject any time earlier than the license's issue date.
2. Keep a **high-water mark**: the latest time ever seen, in two HMAC-protected copies and in the
   audit log. A clock that goes backwards by more than 10 minutes is rejected.
3. Compare with the modification times of the client's own files.
4. At renewal, the office's audit review flags any backwards jump recorded in the log.

## Why the service data is encrypted, chunked and per period

Each service's data is encrypted under a key for the current **data period**, in small chunks. A
license carries only the keys for its purchased services and its period, sealed to the machine's
own key. So an unpaid service never decrypts, a copied license does not work on another machine,
and data copied out during one period does not include the next period's updates.
