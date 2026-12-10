# RC5039: Improper Check for Certificate Revocation

- **Rule:** `RC5039`
- **Slug:** `revocation-check-off`
- **CWE:** CWE-299, CWE-370
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, properties, nginx

## What it reports

Revocation explicitly off or never on in a client that pins/validates
certs itself: PKIXParameters.setRevocationEnabled(false),
com.sun.net.ssl.checkRevocation=false, X509_V_FLAG_CRL_CHECK absent
where X509_STORE_CTX is used manually, ssl.VERIFY_CRL_CHECK_* absent
with custom context. Checked here: java, properties, nginx.

## Reported

```
params.setRevocationEnabled(false);
```

## Not reported

```
params.setRevocationEnabled(true);
```

## Suppress it

Put `rcanary: ignore RC5039` in a comment on the line, or on the line above.

