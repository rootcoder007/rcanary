# RC7507: Insufficient Isolation of System-Dependent Functions

- **Rule:** `RC7507`
- **Slug:** `scattered-platform-code`
- **CWE:** CWE-1100
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

platform-specific calls/branches (.Platform$OS.type,
Sys.info()["sysname"], system(), shell(), #ifdef _WIN32/__APPLE__,
windows.h, os.name/sys.platform) found in more than 3 files or outside
a declared platform module Checked here: repo.

## Reported

```
==> R/a.R <==
if (.Platform$OS.type == "windows") 1
==> R/b.R <==
if (.Platform$OS.type == "windows") 1
==> R/c.R <==
if (.Platform$OS.type == "windows") 1
==> R/d.R <==
if (.Platform$OS.type == "windows") 1
```

## Not reported

```
==> R/platform.R <==
is_windows <- function() .Platform$OS.type == "windows"
==> R/a.R <==
if (is_windows()) 1
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7507` in a comment on the line, or on the line above.

