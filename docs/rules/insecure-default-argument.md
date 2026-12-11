# RC4095: Insecure Default Variable Initialization

- **Rule:** `RC4095`
- **Slug:** `insecure-default-argument`
- **CWE:** CWE-453
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Insecure defaults: function formals named
verify|ssl_verify|verifypeer|secure|tls|check_cert|validate|signature|auth
defaulting to FALSE/False/false, or
insecure|skip_verify|no_check|unsafe|debug defaulting to TRUE, or
url/host/endpoint defaulting to an "http://" non-localhost literal;
php.ini display_errors=On, allow_url_include=On, register_globals=On;
Spring/Flask/Django DEBUG = True committed in production settings
Checked here: r, python, javascript, typescript.

## Reported

```
fetch <- function(url, verify = FALSE) httr::GET(url, httr::config(ssl_verifypeer = verify))
```

## Not reported

```
fetch <- function(url, verify = TRUE) httr::GET(url, httr::config(ssl_verifypeer = verify))
```

## Suppress it

Put `rkanary: ignore RC4095` in a comment on the line, or on the line above.

