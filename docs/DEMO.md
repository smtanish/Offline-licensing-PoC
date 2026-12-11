# Demonstrating the PoC

Three ways to show it, from quickest to most convincing. Part A alone is enough for a first review.

## Before the meeting

```powershell
cd "C:\Users\<you>\Desktop\innefu winter internship\offline-license-poc"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q          # expect: 28 passed
```

Turn off Wi-Fi for the demo. Everything still works, which is the first point to make.

## Part A: one command, about 5 minutes

```powershell
python scripts\demo.py
```

It copies the project to a temporary folder, plays both roles (office and client), then runs
12 attacks. What to say as each block scrolls past:

| Output block | Point to make |
|---|---|
| OFFICE: create keys... | The private key is created and stays in the office, encrypted with a passphrase. Only the public key goes into the client. |
| CLIENT: activation request | The client sends hashes of its machine IDs plus a machine public key. No secrets leave the client. |
| OFFICE: issue | The license is one signed line of text: customer, services, dates, machine binding. |
| CLIENT: install, check, run | Installed read-only and immutable. `ocr` and `export` run; their data is decrypted only now. |
| Attacks 1-2 | Unpurchased service blocked; an edited license fails the signature. |
| Attack 3 | A cloned VM or another machine is rejected. |
| Attack 4 | Setting the clock back is detected. |
| Attack 5 | Even root overwriting the file with another genuine license is caught (hash pinned at install). |
| Attacks 6-8 | Editing or deleting the local state or audit log is detected. |
| Attacks 9, 11 | Patching code or planting a module breaks the office-signed code manifest. |
| Attack 10 | **The key point:** even with every check removed, unpurchased service data cannot be decrypted, because its key is not in the license. |
| Attack 12 | An older license cannot replace a renewal. |
| Audit log | Every install, use and blocked attempt, with time, in a tamper-evident chain. |

The run ends with `12/12 attacks blocked`.

## Part B: live walkthrough on Windows, about 10 minutes

Run the real commands so the audience sees each file.

```powershell
# OFFICE
python -m office.cli init                  # choose a passphrase
python -m office.cli build-client

# CLIENT
python -m client.cli request
notepad activation_request.json            # show: only hashes and a public key

# OFFICE
python -m office.cli issue --request activation_request.json --customer "Demo Corp" --features ocr export --days 365
python -m office.cli inspect license.lic   # show the readable content
python -m office.cli list                  # the office registry

# CLIENT
python -m client.cli install license.lic
python -m client.cli status
python -m client.cli run ocr --text "scanned passport and invoice"
python -m client.cli run gis               # BLOCKED
```

Then the HTTP service:

```powershell
uvicorn client.service:app --port 8000
```

Open `http://127.0.0.1:8000/docs`. Call `GET /license`, then `POST /services/ocr` (allowed)
and `POST /services/gis` (403 with the reason).

Live attacks to try by hand:

1. **Edit the license:** copy `license.lic` to `edited.lic`, change one character in Notepad, then
   `python -m client.cli install edited.lic`. It is rejected as invalid or damaged.
2. **Patch the code:** add a comment line to `client\guard.py`, then run
   `python -m client.cli status`. Blocked: the file no longer matches the signed manifest. Undo the edit.
3. **Delete the state:** delete `state.json` in `%LOCALAPPDATA%\InnefuLicense`, run `status`.
   Blocked. (Reinstall with `install license.lic` afterwards.)
4. **Audit log:** `python -m client.cli audit` shows every event, including the blocked ones.

To reset everything: delete `office_data\`, `%LOCALAPPDATA%\InnefuLicense`,
`%APPDATA%\Innefu\cache`, `license.lic` and `activation_request.json`. The license file is
read-only, so clear its read-only box in its file properties first.

## Part C: real root on a Linux VM (the strongest demo)

This shows the exact scenario from the requirements: a client VM where the customer has root.
Use a VirtualBox Ubuntu VM with networking **disabled**.

1. On Windows, run `office init` and `office build-client` (Part B).
2. Copy the project folder into the VM (shared folder or USB) **without** `office_data\`.
   That folder is the office's secret; the client never gets it.
3. In the VM:
   ```bash
   sudo -i
   cd /path/to/offline-license-poc
   apt install -y python3-venv         # if needed (do this before cutting the network)
   python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
   python -m client.cli request        # as root, so the VM's product UUID is used
   ```
4. Copy `activation_request.json` to Windows, run `office issue` there, and copy `license.lic` back.
   That copy across the air gap is the real offline workflow.
5. In the VM, as root:
   ```bash
   python -m client.cli install license.lic          # "Linux immutable flag: yes"
   lsattr /var/lib/innefu-license/license.lic        # shows the 'i' flag
   rm /var/lib/innefu-license/license.lic            # Operation not permitted, even for root
   python -m client.cli run ocr
   date -s "2026-01-01"                              # roll the clock back
   python -m client.cli status                       # BLOCKED: clock moved back
   date -s "<today's date and time>"                 # restore
   ```
6. **Clone test:** in VirtualBox, make a full clone of the VM and choose to generate new
   hardware addresses. Boot the clone and run `python -m client.cli status`. Expect "license
   belongs to a different machine": the clone gets a new product UUID. If it still passes, the
   clone kept the original UUID; say so, since it shows why hardware binding (TPM or dongle) is
   the next step.

## Questions you are likely to get

**Can root not just patch the Python?** Yes, and the PoC says so (docs/SECURITY.md, section 4).
Patching is detected by the signed manifest. Even a full patch cannot unlock unpurchased
services, because their data is encrypted and the key is not in the license. Production would
also ship compiled code.

**Why not one shared secret key in the client?** Anyone who reads the client could then make
licenses. With signatures the client holds only a public key, which cannot create licenses.

**What happens if the customer's server is replaced?** They send a new request; the office
issues a new license and the registry records the move. One changed identifier (such as a new
network card) is tolerated automatically.

**How do renewals work offline?** The office issues a new file with a later expiry and a higher
sequence number; the customer installs it. Older files can no longer be installed.

**How does this compare to the dongle approach?** The dongle moves the keys and the clock into
hardware, which closes the gaps in docs/SECURITY.md section 4. This PoC is the software layer,
and it can sit on top of a dongle or TPM later.

## Publishing to GitHub

```powershell
git init
git add .
git status                 # check: no office_data/, *.pem, *.lic or trusted_keys.py listed
git commit -m "Offline licensing PoC: signed licenses, offline verification, anti-tamper"
git branch -M main
git remote add origin https://github.com/<your-username>/offline-license-poc.git
git push -u origin main
```

`.gitignore` already excludes the office keys and generated files. Make the repository
**private** unless your manager says otherwise; it is company work.
