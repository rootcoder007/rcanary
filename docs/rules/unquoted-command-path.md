# RC4088: Unquoted Search Path or Element

- **Rule:** `RC4088`
- **Slug:** `unquoted-command-path`
- **CWE:** CWE-428
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

R: system()/shell()/pipe() (and C system()/popen()/CreateProcess with
NULL app name) whose command is paste/paste0/sprintf with the
executable part taken from
R.home()/Sys.which()/file.path()/normalizePath()/system.file() or a
path variable, not wrapped in shQuote(); prefer system2() with
command= Checked here: r.

## Reported

```
system(paste0(R.home("bin"), "/R CMD build ", pkg))
```

## Not reported

```
system2(file.path(R.home("bin"), "R"), c("CMD", "build", shQuote(pkg)))
```

## Suppress it

Put `rcanary: ignore RC4088` in a comment on the line, or on the line above.

