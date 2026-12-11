# RC4259: Insufficiently Controlled Parser Differential

- **Rule:** `RC4259`
- **Slug:** `parser-differential`
- **CWE:** CWE-1471
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Value validated with one parser and consumed by another: URL/host
checked by regex/strsplit/urltools then fetched by curl/httr/requests;
path checked as string then opened; JSON validated by regex then
parsed. Aggregate also of unnormalised-identifier-check (CWE-1289).
Checked here: r, python.

## Reported

```
if (grepl("^https://ok\\.org", u)) httr::GET(u)
```

## Not reported

```
if (identical(curl::curl_parse_url(u)$host, "ok.org")) httr::GET(u)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4259` in a comment on the line, or on the line above.

