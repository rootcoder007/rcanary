# RC4145: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute

- **Rule:** `RC4145`
- **Slug:** `cookie-without-secure`
- **CWE:** CWE-614
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

cookie set without Secure: R plumber res$setCookie() without secure =
TRUE; Flask set_cookie without secure=True or SESSION_COOKIE_SECURE =
False; Django SESSION_COOKIE_SECURE/CSRF_COOKIE_SECURE False; Express
res.cookie / express-session cookie.secure false or absent; PHP
setcookie/session_set_cookie_params secure false; Java Cookie without
setSecure(true), web.xml <secure>false Checked here: r, python,
javascript, typescript, php, java.

## Reported

```
res$setCookie("sid", id, http = TRUE)
```

## Not reported

```
res$setCookie("sid", id, http = TRUE, secure = TRUE)
```

## Suppress it

Put `rcanary: ignore RC4145` in a comment on the line, or on the line above.

