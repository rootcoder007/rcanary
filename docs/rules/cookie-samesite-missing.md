# RC4244: Sensitive Cookie with Improper SameSite Attribute

- **Rule:** `RC4244`
- **Slug:** `cookie-samesite-missing`
- **CWE:** CWE-1275
- **Severity:** warning
- **Precision:** high
- **Languages:** r, javascript, typescript, python, php

## What it reports

Cookie setters without SameSite or with SameSite=None without Secure: R
plumber res$setCookie(), shiny/httpuv Set-Cookie header strings;
express res.cookie(); Flask/Django set_cookie(); PHP setcookie(); Go
http.Cookie{}; Java Cookie / Set-Cookie headers. Checked here: r,
javascript, typescript, python, php.

## Reported

```
res$setCookie("sid", sid, http = TRUE)
```

## Not reported

```
res$setCookie("sid", sid, http = TRUE, secure = TRUE, sameSite = "Strict")
```

## Suppress it

Put `rcanary: ignore RC4244` in a comment on the line, or on the line above.

