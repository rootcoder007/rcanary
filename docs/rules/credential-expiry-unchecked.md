# RC6035: Improper Check for Credential Expiration

- **Rule:** `RC6035`
- **Slug:** `credential-expiry-unchecked`
- **CWE:** CWE-1469
- **Severity:** error
- **Precision:** high
- **Languages:** javascript, typescript, go

## What it reports

JWT/certificate validation with expiry checks disabled:
jwt.decode(options={"verify_exp": False}), jwt.verify(...,
{ignoreExpiration: true}), Go jwt.WithoutClaimsValidation,
X509_V_FLAG_NO_CHECK_TIME, R curl/openssl verification without time
checks; manual JWT decode (base64 split) without reading exp. Checked
here: javascript, typescript, go.

## Reported

```
jwt.verify(t, k, {ignoreExpiration: true})
```

## Not reported

```
jwt.verify(t, k)
```

## Suppress it

Put `rkanary: ignore RC6035` in a comment on the line, or on the line above.

