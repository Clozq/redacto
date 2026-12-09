# Security notes

## Keys

Pseudonyms, `hash` and `synthetic` values are keyed: the same key gives the same pseudonym for
a value in every process, and without the key nobody can compute one. Treat the key like any
other secret.

- Generate it once per deployment from a secure random source, at least 32 bytes (not enforced: any non-empty key is accepted), and keep it
  in your secret manager. Pass it through an environment variable (`key_env=` in the
  integrations, `--key-env` on the command line), never in code, settings files or arguments.
- Without a key, redacto uses a random per-process key and warns (`NoKeyWarning`): pseudonyms then
  differ between processes and restarts.
- `repr` of a session or redactor never shows the key, and errors never include it.

```sh
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## Guessing a pseudonym

A pseudonym is a keyed BLAKE3 hash of the entity type and the normalized value, cut to 8 hex
characters by default. Without the key, a pseudonym tells nothing about the value. But anyone who
holds the key, or who can submit values to a redactor using it, can confirm a guess ("is
`<PERSON_1A2B3C4D>` Ada?") by redacting the guess and comparing. Limit that:

- Keep the key on the server; never expose a redaction endpoint that echoes pseudonyms to the
  people the data is about.
- Use separate keys per tenant or per data set, so tokens cannot be linked across them.
- Where linking across conversations is not needed, give each conversation its own key.
- Rotate keys: after rotation every value gets a new pseudonym, so old and new data no longer
  link (keep the old key while you still need to join old data).

## The vault

A session keeps each pseudonym it emitted with its original value, in memory, so `restore` can
put values back. `export_vault` encrypts it with XChaCha20-Poly1305 under a separate vault key of
at least 16 bytes. The cipher key is derived from it with BLAKE3 `derive_key`, which does not stretch it, so it
must be random, not a password.
`ttl=` wipes the vault that long after its first entry; `forget()` wipes it now (memory is zeroed
on a best-effort basis).

```python
import secrets

import redacto

key = secrets.token_bytes(32)  # pseudonym key: from your secret manager in real use
session = redacto.Session(key=key, ttl=3600)
safe = redacto.redact(
    "Email jane@example.com", operators={"DEFAULT": {"type": "pseudonym"}}, session=session
).text

# Re-key a stored vault: open it with the old vault key, save it under the new one.
old_vault_key, new_vault_key = secrets.token_bytes(32), secrets.token_bytes(32)
blob = session.export_vault(old_vault_key)
fresh = redacto.Session(key=key)
fresh.import_vault(blob, old_vault_key)
blob = fresh.export_vault(new_vault_key)
assert fresh.restore(safe) == "Email jane@example.com"
session.forget()
```

## What redaction does not do

Detection is pattern-based, so values outside the built-in formats pass through: read
[what redacto detects and what it misses](detection.md). Redacted text can still identify
someone through context (a job title, a rare event). Keep logs of raw values out of reach, and
review what your rules miss on your own data.
