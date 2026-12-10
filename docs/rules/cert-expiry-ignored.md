# RC5038: Improper Validation of Certificate Expiration

- **Rule:** `RC5038`
- **Slug:** `cert-expiry-ignored`
- **CWE:** CWE-298
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp, java

## What it reports

Verify callbacks that ignore expiry: C SSL_CTX_set_verify callback body
containing X509_V_ERR_CERT_HAS_EXPIRED / X509_V_ERR_CERT_NOT_YET_VALID
followed by return 1; Java checkValidity() inside catch that swallows
CertificateExpiredException; X509_V_FLAG_NO_CHECK_TIME set. Checked
here: c, cpp, java.

## Reported

```
if (err == X509_V_ERR_CERT_HAS_EXPIRED) return 1;
```

## Not reported

```
return preverify_ok;
```

## Suppress it

Put `rcanary: ignore RC5038` in a comment on the line, or on the line above.

