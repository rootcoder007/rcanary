# RC4126: Cleartext Storage of Sensitive Information in an Environment Variable

- **Rule:** `RC4126`
- **Slug:** `secret-in-env-var`
- **CWE:** CWE-526
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, bash, dockerfile, yaml

## What it reports

Sys.setenv()/os.environ[...]= /export with a name matching
key|token|secret|password and a literal or decrypted value; Dockerfile
ENV with secret-named key; CI env: with secret-named literal (not ${{
secrets.* }}). Checked here: r, python, bash, dockerfile, yaml.

## Reported

```
Sys.setenv(API_KEY = decrypted_key)
```

## Not reported

```
Sys.setenv(API_KEY_FILE = "/run/secrets/api_key")
```

## Suppress it

Put `rkanary: ignore RC4126` in a comment on the line, or on the line above.

