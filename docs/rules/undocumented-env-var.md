# RC7501: Incomplete Documentation of Program Execution

- **Rule:** `RC7501`
- **Slug:** `undocumented-env-var`
- **CWE:** CWE-1112
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

environment variables and CLI options read by code (Sys.getenv("X"),
getenv("X"), os.environ["X"], commandArgs()/argparse option names,
options("pkg.x")) whose names appear nowhere in README, man/Rd,
vignettes or docs Checked here: repo.

## Reported

```
==> R/a.R <==
key <- Sys.getenv("APP_KEY")
==> README.md <==
# app
```

## Not reported

```
==> R/a.R <==
key <- Sys.getenv("APP_KEY")
==> README.md <==
Set APP_KEY to the API key.
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7501` in a comment on the line, or on the line above.

