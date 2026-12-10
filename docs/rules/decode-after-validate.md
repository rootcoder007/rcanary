# RC4029: Improper Handling of Alternate Encoding

- **Rule:** `RC4029`
- **Slug:** `decode-after-validate`
- **CWE:** CWE-173
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

path-validate-before-decode extended across languages: a
validated/sanitized value later passed to a decoder (R
URLdecode/curl_unescape/iconv; Python
urllib.parse.unquote/bytes.decode; JS decodeURIComponent/unescape;
Java URLDecoder.decode; PHP urldecode/rawurldecode) before a
path/HTML/SQL sink Checked here: r, python, javascript, typescript.

## Reported

```
if (!grepl("\\.\\.", p)) readLines(file.path(d, URLdecode(p)))
```

## Not reported

```
p <- URLdecode(p); if (!grepl("\\.\\.", p)) readLines(file.path(d, p))
```

## Suppress it

Put `rcanary: ignore RC4029` in a comment on the line, or on the line above.

