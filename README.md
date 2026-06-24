# vault.rb

A tiny, dependency-free Ruby script for keeping passwords (or any text) in a
single encrypted file you edit in Vim — the same idea as Rails encrypted
credentials, but unlocked with a password instead of a `master.key`.

## Requirements

- Ruby (tested on 3.4) — uses only the standard library (`openssl`, `io/console`).
- `vim` on your `PATH`.

## Usage

```bash
ruby vault.rb [path]                  # unlock & edit in Vim, re-encrypt on save
ruby vault.rb change-password [path]  # re-key the vault (asks for the old password)
ruby vault.rb help                    # show usage (also -h / --help)
```

The default path is `secrets.vault` when none is given.

### First run (file doesn't exist)

```bash
$ ruby vault.rb secrets.vault
secrets.vault does not exist — creating a new vault.
Choose a new password:
Confirm password:
# Vim opens on an empty buffer — type your secrets, then :wq
Saved and encrypted secrets.vault.
```

### Editing later

```bash
$ ruby vault.rb secrets.vault
Password to unlock secrets.vault:
# Vim opens with your decrypted text — edit, then :wq
Saved and encrypted secrets.vault.
```

If you quit Vim without changing anything, the file is left untouched. A wrong
password aborts cleanly instead of showing garbage.

### Changing the password

```bash
$ ruby vault.rb change-password secrets.vault
Password to unlock secrets.vault:   # the OLD password — required
Choose a new password:
Confirm password:
Password changed for secrets.vault.
```

## Security model

| Concern | How it's handled |
|---|---|
| Confidentiality + integrity | **AES-256-GCM** — an authenticated cipher; tampering or a wrong key fails verification rather than returning garbage. |
| Password → key | **scrypt** KDF (`N=2¹⁶, r=8, p=1`), memory-hard to resist GPU/ASIC brute-forcing. |
| Nonce reuse | A fresh random **salt and IV** are generated on every save, so no key/nonce pair is ever reused. |
| Crash safety | Writes go to `path.tmp` then `rename` into place — **atomic**, so the vault is never left half-written. |
| Old-password enforcement | `change-password` must **decrypt** before it can re-encrypt; without the old password GCM won't decrypt, so re-keying is impossible. This is a cryptographic guarantee, not a bypassable check. |
| Plaintext on disk while editing | Lives only in a `0600` tempfile that is **overwritten with zeros, then unlinked** when Vim exits. |
| Vim leaks | Vim is launched with `-n -i NONE` and `noundofile/nobackup/nowritebackup`, disabling swap files, `viminfo`, persistent undo, and backups. |

## File format

The encrypted file is a single base64 blob of:

```
"VAULT1" ‖ salt(16) ‖ iv(12) ‖ gcm_tag(16) ‖ ciphertext
```

The `VAULT1` marker is also fed in as GCM additional authenticated data, so the
version tag is covered by the integrity check.

## Caveats

- There is **no password recovery** — forget the password and the data is gone.
  That's the point. Keep a backup of the password somewhere safe.
- Security depends on your password's strength; scrypt slows brute-forcing but
  can't rescue a weak password.
- For maximum hygiene, edit on a machine where `$TMPDIR` is a RAM disk so the
  decrypted tempfile never reaches persistent storage.
