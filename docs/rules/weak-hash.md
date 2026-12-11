# RC1007: A broken hash algorithm is used

- **Rule:** `RC1007`
- **Slug:** `weak-hash`
- **CWE:** CWE-327, CWE-328
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

digest(), tools::md5sum() or OpenSSL is used with MD5 or SHA-1.

## Reported

```
digest::digest(x, algo = "md5")
```

## Not reported

```
digest::digest(x, algo = "sha256")
```

## Suppress it

Put `rkanary: ignore RC1007` in a comment on the line, or on the line above.

