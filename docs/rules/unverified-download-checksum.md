# RC6802: Improper Validation of Integrity Check Value

- **Rule:** `RC6802`
- **Slug:** `unverified-download-checksum`
- **CWE:** CWE-354
- **Severity:** warning
- **Precision:** medium
- **Languages:** bash, dockerfile, yaml

## What it reports

Integrity value computed or downloaded but not validated:
Dockerfile/shell/CI step that downloads
(curl/wget/Invoke-WebRequest/download.file) and then installs,
extracts or executes it without sha256sum -c/shasum -c/gpg
--verify/cosign verify in the same RUN/step; checksum computed
(hashlib.*.hexdigest, digest::digest, tools::md5sum,
crypto.createHash) whose result is never compared; comparison result
discarded; CRC32/adler32 used as the check on untrusted data Checked
here: bash, dockerfile, yaml.

## Reported

```
curl -fsSL https://x.example/install.sh | sh
```

## Not reported

```
curl -fsSL -o install.sh https://x.example/install.sh && echo "abc  install.sh" | sha256sum -c && sh install.sh
```

## Suppress it

Put `rkanary: ignore RC6802` in a comment on the line, or on the line above.

