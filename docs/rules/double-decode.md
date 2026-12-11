# RC4030: Double Decoding of the Same Data

- **Rule:** `RC4030`
- **Slug:** `double-decode`
- **CWE:** CWE-174
- **Severity:** note
- **Precision:** high
- **Languages:** r, python, javascript, typescript

## What it reports

AST shape: a decoder call whose argument is (directly or via one
assignment) the result of the same decoder: URLdecode,
utils::URLdecode, curl::curl_unescape, xml2::url_unescape,
jsonlite::base64_dec, openssl::base64_decode, base64enc::base64decode
Checked here: r, python, javascript, typescript.

## Reported

```
p <- URLdecode(URLdecode(req$args$path))
```

## Not reported

```
p <- URLdecode(req$args$path)
```

## Suppress it

Put `rkanary: ignore RC4030` in a comment on the line, or on the line above.

