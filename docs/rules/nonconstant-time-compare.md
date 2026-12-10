# RC4607: Observable Timing Discrepancy

- **Rule:** `RC4607`
- **Slug:** `nonconstant-time-compare`
- **CWE:** CWE-208, CWE-697
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

R: ==, !=, identical() or all.equal() where an operand is an identifier
or Sys.getenv() name matching
(?i)pass(word|wd)?|secret|token|api_?key|private_?key|credential or
names hmac|signature|digest|mac|tag, or is the output of
openssl::sha256/hmac/digest::hmac. C/C++: memcmp()/strcmp()/strncmp()
where an argument identifier matches
mac|tag|hmac|signature|digest|secret|token|key (suggest
CRYPTO_memcmp/sodium_memcmp/timingsafe_bcmp/openssl::bytes equality)
Checked here: r.

## Reported

```
if (identical(req$HTTP_X_SIGNATURE, openssl::sha256(body, key))) ok()
```

## Not reported

```
if (isTRUE(openssl:::bytes_equal(sig, expected))) ok()
```

## Suppress it

Put `rcanary: ignore RC4607` in a comment on the line, or on the line above.

