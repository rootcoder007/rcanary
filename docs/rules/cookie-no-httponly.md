# RC4206: Sensitive Cookie Without 'HttpOnly' Flag

- **Rule:** `RC4206`
- **Slug:** `cookie-no-httponly`
- **CWE:** CWE-1004
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript, xml

## What it reports

session/auth cookie set without HttpOnly: plumber res$setCookie()
without http = TRUE; set_cookie() without httponly=True; res.cookie()
without httpOnly; setcookie() without httponly;
SESSION_COOKIE_HTTPONLY=False; web.xml <http-only>false Checked here:
r, python, javascript, typescript, xml.

## Reported

```
res$setCookie("sid", sid)
```

## Not reported

```
res$setCookie("sid", sid, http = TRUE, secure = TRUE)
```

## Suppress it

Put `rkanary: ignore RC4206` in a comment on the line, or on the line above.

