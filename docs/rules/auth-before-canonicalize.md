# RC4132: Incorrect Behavior Order: Authorization Before Parsing and Canonicalization

- **Rule:** `RC4132`
- **Slug:** `auth-before-canonicalize`
- **CWE:** CWE-551, CWE-647
- **Severity:** warning
- **Precision:** low
- **Languages:** r, javascript, typescript, java

## What it reports

Auth filters that test the raw request path (plumber filter / httpuv
app testing req$PATH_INFO, Express req.originalUrl/req.url, servlet
getRequestURI()) with startsWith/regex/== before any
URLdecode/normalizePath/path.normalize/canonicalisation on that value;
nginx location auth on undecoded paths with merge_slashes off. Checked
here: r, javascript, typescript, java.

## Reported

```
#* @filter auth
function(req) { if (startsWith(req$PATH_INFO, "/admin")) check(req); plumber::forward() }
```

## Not reported

```
#* @filter auth
function(req) { p <- utils::URLdecode(req$PATH_INFO); if (startsWith(p, "/admin")) check(req); plumber::forward() }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4132` in a comment on the line, or on the line above.

