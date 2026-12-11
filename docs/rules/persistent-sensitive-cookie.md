# RC4129: Use of Persistent Cookies Containing Sensitive Information

- **Rule:** `RC4129`
- **Slug:** `persistent-sensitive-cookie`
- **CWE:** CWE-539
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Cookie setters with an expiry (plumber res$setCookie(expiration = ),
cookies::set_cookie(expiration = ), Flask set_cookie(max_age/expires),
Express res.cookie({maxAge}), PHP setcookie(expires), Java
Cookie.setMaxAge(>0)) whose name or value is secret/PII-named
(password, ssn, email, card, token other than opaque session ids).
Checked here: r, python.

## Reported

```
res$setCookie("password", pw, expiration = 30 * 86400)
```

## Not reported

```
res$setCookie("sid", sid, http = TRUE, secure = TRUE)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4129` in a comment on the line, or on the line above.

