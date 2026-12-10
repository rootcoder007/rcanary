# RC4050: Storage of File with Sensitive Data Under Web Root

- **Rule:** `RC4050`
- **Slug:** `write-under-www`
- **CWE:** CWE-219
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

AST: write sinks (writeLines, write.csv, write.table, saveRDS, save,
file.copy to=, download.file destfile=, writeBin, cat(file=)) whose
path argument is a literal or file.path() beginning with www/ or
inst/www/ (shiny serves www/ publicly) or a plumber
pr_static()/@assets directory Checked here: r.

## Reported

```
saveRDS(user_data, "www/cache.rds")
```

## Not reported

```
saveRDS(user_data, file.path(tools::R_user_dir("app", "cache"), "cache.rds"))
```

## Suppress it

Put `rcanary: ignore RC4050` in a comment on the line, or on the line above.

