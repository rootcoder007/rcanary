# RC4073: Cleartext Storage of Sensitive Information in a Cookie

- **Rule:** `RC4073`
- **Slug:** `secret-in-cookie`
- **CWE:** CWE-315
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

plumber res$setCookie(name, value) where name or value variable matches
the secret regex, or http cookie header built with paste() containing
a secret-named variable, outside plumber::session_cookie(key). Checked
here: r.

## Reported

```
res$setCookie("token", token)
```

## Not reported

```
res$setCookie("sid", session_id, http = TRUE, secure = TRUE)
```

## Suppress it

Put `rcanary: ignore RC4073` in a comment on the line, or on the line above.

