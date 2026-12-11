# RC7039: Improper Authorization in Handler for Custom URL Scheme

- **Rule:** `RC7039`
- **Slug:** `url-scheme-handler-unvalidated`
- **CWE:** CWE-939
- **Severity:** warning
- **Precision:** low
- **Languages:** java, kotlin, javascript, typescript

## What it reports

custom URL scheme declared (<data android:scheme>, CFBundleURLSchemes,
setAsDefaultProtocolClient) and its handler uses getData()/url
parameters to perform actions without validation or user confirmation
Checked here: java, kotlin, javascript, typescript.

## Reported

```
Uri u = getIntent().getData(); transfer(u.getQueryParameter("to"));
```

## Not reported

```
Uri u = getIntent().getData(); if (isAllowed(u)) confirmThenTransfer(u.getQueryParameter("to"));
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7039` in a comment on the line, or on the line above.

