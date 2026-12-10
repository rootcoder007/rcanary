# RC5036: Unverified Ownership

- **Rule:** `RC5036`
- **Slug:** `unverified-ownership`
- **CWE:** CWE-283
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Loading config/plugins/keys from a path without an owner check:
open/fopen/source()/readRDS/importlib on files under $HOME, /tmp, or
getenv-derived dirs with no stat()/os.stat().st_uid/file.info()$uid
comparison in the function. Checked here: r, python.

## Reported

```
source(file.path(Sys.getenv("HOME"), ".apprc"))
```

## Not reported

```
fi <- file.info(p, extra_cols = TRUE); if (fi$uname != Sys.info()[["user"]]) stop("not owned")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5036` in a comment on the line, or on the line above.

