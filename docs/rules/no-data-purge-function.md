# RC4243: Improper Scrubbing of Sensitive Data from Decommissioned Device

- **Rule:** `RC4243`
- **Slug:** `no-data-purge-function`
- **CWE:** CWE-1266
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Package writes persistent data (tools::R_user_dir,
rappdirs::user_data_dir, platformdirs/appdirs in Python, ~/.config
paths) but exports no function that removes that directory
(unlink(..., recursive=TRUE) on the same path). Checked here: r,
python.

## Reported

```
saveRDS(tok, file.path(tools::R_user_dir("pkg"), "tok.rds"))
```

## Not reported

```
saveRDS(tok, file.path(tools::R_user_dir("pkg"), "tok.rds"))
purge <- function() unlink(tools::R_user_dir("pkg"), recursive = TRUE)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4243` in a comment on the line, or on the line above.

