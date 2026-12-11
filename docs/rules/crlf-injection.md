# RC4007: Improper Neutralization of CRLF Sequences

- **Rule:** `RC4007`
- **Slug:** `crlf-injection`
- **CWE:** CWE-93, CWE-113
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

taint -> header/line-structured sinks: httr::add_headers(),
curl::handle_setheaders(), plumber res$setHeader()/res$setCookie(),
sendmailR::sendmail(subject=, headers=), emayili subject()/header();
sanitizer: gsub('[\r\n]', '', x) recognised as clear for kind crlf
Checked here: r.

## Reported

```
res$setHeader('X-User', req$args$name)
```

## Not reported

```
res$setHeader('X-User', gsub('[\\r\\n]', '', req$args$name))
```

## Suppress it

Put `rkanary: ignore RC4007` in a comment on the line, or on the line above.

