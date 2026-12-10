# RC4036: Improper Handling of URL Encoding (Hex Encoding)

- **Rule:** `RC4036`
- **Slug:** `url-decode-handling`
- **CWE:** CWE-177
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Aggregate of double-decode (CWE-174) and decode-after-validate
(CWE-173/180) restricted to URL decoders (URLdecode, curl_unescape,
unquote, decodeURIComponent, URLDecoder.decode, urldecode) Checked
here: r, python, javascript, typescript.

## Reported

```
f <- URLdecode(basename(req$args$f))
```

## Not reported

```
f <- basename(URLdecode(req$args$f))
```

## Suppress it

Put `rcanary: ignore RC4036` in a comment on the line, or on the line above.

