# RC4035: Incorrect Behavior Order: Validate Before Canonicalize

- **Rule:** `RC4035`
- **Slug:** `path-validate-before-decode`
- **CWE:** CWE-180
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Taint extension: a value sanitized by
basename()/normalizePath()/fs::path_sanitize() is passed through
URLdecode/curl_unescape/iconv/enc2native/chartr before reaching a path
sink (RC1004/RC1009/RC1012 sinks); decoders after a sanitizer re-raise
the 'path' kind Checked here: r.

## Reported

```
f <- URLdecode(basename(req$args$f)); readLines(file.path(dir, f))
```

## Not reported

```
f <- basename(URLdecode(req$args$f)); readLines(file.path(dir, f))
```

## Suppress it

Put `rcanary: ignore RC4035` in a comment on the line, or on the line above.

