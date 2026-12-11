# RC4203: Improper Enforcement of Message Integrity During Transmission in a Communication Channel

- **Rule:** `RC4203`
- **Slug:** `plaintext-transport`
- **CWE:** CWE-924, CWE-1428
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, go

## What it reports

data sent/received over unauthenticated channels: http:// literals to
url()/download.file()/httr/curl/requests/fetch,
socketConnection()/socket send of serialize() output to a remote host
without TLS/HMAC, AES-CBC/CTR use with no MAC call Checked here: r,
python, javascript, typescript, go.

## Reported

```
download.file("http://example.org/data.rds", f)
```

## Not reported

```
download.file("https://example.org/data.rds", f)
```

## Suppress it

Put `rkanary: ignore RC4203` in a comment on the line, or on the line above.

