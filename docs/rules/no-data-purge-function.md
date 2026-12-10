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

## Suppress it

Put `rcanary: ignore RC4243` in a comment on the line, or on the line above.

