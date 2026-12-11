# RC4081: Use of Less Trusted Source

- **Rule:** `RC4081`
- **Slug:** `less-trusted-source`
- **CWE:** CWE-348
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, php, javascript, typescript

## What it reports

Less-trusted source preferred: client IP taken from
X-Forwarded-For/X-Real-IP header (req$HTTP_X_FORWARDED_FOR,
request.headers['X-Forwarded-For'], $_SERVER['HTTP_X_FORWARDED_FOR'])
when REMOTE_ADDR is available and no trusted-proxy config
(set_real_ip_from, ProxyFix, trust proxy) exists. Checked here: r,
python, php, javascript, typescript.

## Reported

```
ip <- req$HTTP_X_FORWARDED_FOR
```

## Not reported

```
ip <- req$REMOTE_ADDR
```

## Suppress it

Put `rkanary: ignore RC4081` in a comment on the line, or on the line above.

