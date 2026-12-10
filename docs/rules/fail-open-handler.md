# RC4147: Not Failing Securely

- **Rule:** `RC4147`
- **Slug:** `fail-open-handler`
- **CWE:** CWE-636
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java

## What it reports

error/exception handler (R tryCatch(error=)/try fallback, Python
except, JS catch, Java catch) inside a function or route named
*auth*|*verify*|*check*|*valid*|*permit* that returns TRUE/True/allow
or sets an authorised flag; or a fallback that disables TLS
verification (ssl_verifypeer = 0, verify=False) on error Checked here:
r, python, javascript, typescript, java.

## Reported

```
ok <- tryCatch(openssl::signature_verify(d, s, pk), error = function(e) TRUE)
```

## Not reported

```
ok <- tryCatch(openssl::signature_verify(d, s, pk), error = function(e) FALSE)
```

## Suppress it

Put `rcanary: ignore RC4147` in a comment on the line, or on the line above.

