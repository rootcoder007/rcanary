# RC5156: Use of Object without Invoking Destructor Method

- **Rule:** `RC5156`
- **Slug:** `missing-release-call`
- **CWE:** CWE-1091
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, c, cpp

## What it reports

acquired object/handle not released on all paths (CFG): C
malloc/fopen/new without free/fclose/delete; R file()/url()/gzfile()
connection without close() or on.exit(close()); Python open() outside
with; Java stream outside try-with-resources Checked here: r, python,
c, cpp.

## Reported

```
con <- file(p, "r"); x <- readLines(con)
```

## Not reported

```
con <- file(p, "r"); on.exit(close(con)); x <- readLines(con)
```

## Suppress it

Put `rcanary: ignore RC5156` in a comment on the line, or on the line above.

