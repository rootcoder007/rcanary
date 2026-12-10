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

## Suppress it

Put `rcanary: ignore RC7039` in a comment on the line, or on the line above.

