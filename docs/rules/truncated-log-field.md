# RC4051: Truncation of Security-relevant Information

- **Rule:** `RC4051`
- **Slug:** `truncated-log-field`
- **CWE:** CWE-222
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Logging call whose argument truncates request/security data:
substr()/strtrim()/substring() of req$/input$ fields, Python s[:N], JS
slice(0, N), C format %.Ns, or a logger configured with a max message
length Checked here: r, python.

## Reported

```
log_info("bad request: ", substr(req$postBody, 1, 20))
```

## Not reported

```
log_info("bad request: ", encodeString(req$postBody))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4051` in a comment on the line, or on the line above.

