# RC4082: Exposure of Private Personal Information to an Unauthorized Actor

- **Rule:** `RC4082`
- **Slug:** `pii-exposure`
- **CWE:** CWE-359
- **Severity:** warning
- **Precision:** low
- **Languages:** python, javascript, typescript, r

## What it reports

Personal data exposed: log/print/message/cat/console.log/logger.* of
variables or fields named
ssn|sin|dob|birth|email|phone|address|health|diagnosis|passport|licence;
committed data files (csv/tsv/rds/RData/json/xlsx/sqlite in repo or
inst/extdata) whose content matches email, phone, SIN/SSN or
date-of-birth patterns; exported datasets with such columns Checked
here: python, javascript, typescript, r.

## Reported

```
logger.info("signup %s %s", user.email, user.dob)
```

## Not reported

```
logger.info("signup %s", user.id)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4082` in a comment on the line, or on the line above.

