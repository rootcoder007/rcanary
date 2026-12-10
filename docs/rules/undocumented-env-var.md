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

## Suppress it

Put `rcanary: ignore RC7501` in a comment on the line, or on the line above.

