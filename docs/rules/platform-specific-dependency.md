# RC7707: Use of Platform-Dependent Third Party Components

- **Rule:** `RC7707`
- **Slug:** `platform-specific-dependency`
- **CWE:** CWE-1103
- **Severity:** note
- **Precision:** medium
- **Languages:** dcf, json, text

## What it reports

DESCRIPTION OS_type or SystemRequirements naming one OS,
Imports/Depends on a CRAN package with OS_type set; package.json deps
with an `os` field; Python deps with sys_platform markers only for
some platforms; Cargo target-specific deps without alternatives
Checked here: dcf, json, text.

## Reported

```
Package: demo
Imports: Rmpi
```

## Not reported

```
Package: demo
Imports: parallel
```

## Suppress it

Put `rcanary: ignore RC7707` in a comment on the line, or on the line above.

