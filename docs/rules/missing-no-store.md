# RC4125: Use of Web Browser Cache Containing Sensitive Information

- **Rule:** `RC4125`
- **Slug:** `missing-no-store`
- **CWE:** CWE-525
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

HTTP handlers that set session/auth cookies or serve routes named
login|account|admin|token without a Cache-Control: no-store header
(plumber res$setHeader, Flask/Express response headers, nginx
add_header); HTML password inputs without
autocomplete="off"/"new-password". Checked here: r, python,
javascript, typescript.

## Reported

```
#* @get /account
function(res) { res$setCookie("sid", sid); acct }
```

## Not reported

```
#* @get /account
function(res) { res$setHeader("Cache-Control", "no-store"); res$setCookie("sid", sid); acct }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4125` in a comment on the line, or on the line above.

