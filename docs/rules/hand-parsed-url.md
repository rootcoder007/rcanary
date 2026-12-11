# RC4028: Improper Handling of Inconsistent Special Elements

- **Rule:** `RC4028`
- **Slug:** `hand-parsed-url`
- **CWE:** CWE-168
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

Security decision (host/scheme allowlist, redirect check) on a URL
parsed by hand with regex/strsplit/split on "://", "@", "/" instead of
a URL parser (curl::curl_parse_url, httr::parse_url, urllib.parse, new
URL(), net/url); two parsers then disagree on inconsistent special
elements Checked here: r, python, javascript, typescript.

## Reported

```
host <- strsplit(sub("^https?://", "", u), "/")[[1]][1]
```

## Not reported

```
host <- curl::curl_parse_url(u)$host
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4028` in a comment on the line, or on the line above.

