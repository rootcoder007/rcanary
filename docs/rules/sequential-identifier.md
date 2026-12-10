# RC6013: Predictable Value Range from Previous Values

- **Rule:** `RC6013`
- **Slug:** `sequential-identifier`
- **CWE:** CWE-343
- **Severity:** note
- **Precision:** low
- **Languages:** python, r, javascript, typescript, java, go, c, cpp

## What it reports

Sequential/incrementing identifiers used as secrets or object ids
exposed externally: id <- id + 1 / counter++ / AUTO_INCREMENT values
assigned to token/session/reset/invite names or returned in URLs.
Checked here: python, r, javascript, typescript, java, go, c, cpp.

## Reported

```
reset_token = last_token + 1
```

## Not reported

```
reset_token = secrets.token_urlsafe(32)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6013` in a comment on the line, or on the line above.

