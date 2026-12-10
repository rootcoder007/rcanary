# RC4601: External Control of System or Configuration Setting

- **Rule:** `RC4601`
- **Slug:** `config-injection`
- **CWE:** CWE-15
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R taint: rc_sources + shiny/plumber request -> Sys.setenv(),
Sys.setlocale(), options(), Sys.umask(), .libPaths(); C:
setenv()/putenv() with non-literal value Checked here: r, c, cpp.

## Reported

```
Sys.setenv(R_LIBS_USER = commandArgs(TRUE)[1])
```

## Not reported

```
Sys.setenv(R_LIBS_USER = match.arg(commandArgs(TRUE)[1], allowed_dirs))
```

## Suppress it

Put `rcanary: ignore RC4601` in a comment on the line, or on the line above.

