# RC4046: Observable Behavioral Discrepancy

- **Rule:** `RC4046`
- **Slug:** `auth-early-return`
- **CWE:** CWE-205
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Auth handler that returns on the unknown-user branch before calling the
password hash/verify function (sodium::password_verify,
bcrypt::checkpw, openssl hash, bcrypt.compare, password_verify,
PasswordEncoder.matches) that the other branch calls: response time
reveals account existence Checked here: r, python.

## Reported

```
if (is.null(u)) return(FALSE); sodium::password_verify(u$hash, pw)
```

## Not reported

```
h <- if (is.null(u)) dummy_hash else u$hash; ok <- sodium::password_verify(h, pw); !is.null(u) && ok
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4046` in a comment on the line, or on the line above.

