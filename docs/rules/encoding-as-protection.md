# RC8020: Policy Uses Obsolete Encoding

- **Rule:** `RC8020`
- **Slug:** `encoding-as-protection`
- **CWE:** CWE-1267
- **Severity:** warning
- **Precision:** low
- **Languages:** r, javascript, typescript, python

## What it reports

Credential or access-control value protected only by an encoding:
base64 (jsonlite::base64_enc, base64enc, openssl::base64_encode, btoa,
b64encode), ROT13 (chartr), hex or XOR with a constant, then stored or
compared as the protection; HDL: access policy decoded from a field
marked legacy/deprecated. Checked here: r, javascript, typescript,
python.

## Reported

```
cfg$pw <- jsonlite::base64_enc(charToRaw(pw))
```

## Not reported

```
cfg$pw <- sodium::password_store(pw)
```

## Suppress it

Put `rcanary: ignore RC8020` in a comment on the line, or on the line above.

