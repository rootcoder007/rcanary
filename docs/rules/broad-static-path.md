# RC4133: Files or Directories Accessible to External Parties

- **Rule:** `RC4133`
- **Slug:** `broad-static-path`
- **CWE:** CWE-552
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Aggregate of vcs-dir-exposed (527), core-dump-exposure (528),
acl-file-exposed (529), backup-file-exposed (530),
directory-listing-enabled (548), plus broad-static-path:
shiny::addResourcePath(), plumber pr_static()/@assets, httpuv
staticPath, Express static(), Flask static_folder pointing at "/",
"~", ".", getwd(), path.expand("~") or the project root. Checked here:
r.

## Reported

```
shiny::addResourcePath("files", "~")
```

## Not reported

```
shiny::addResourcePath("files", system.file("www", package = "app"))
```

## Suppress it

Put `rcanary: ignore RC4133` in a comment on the line, or on the line above.

