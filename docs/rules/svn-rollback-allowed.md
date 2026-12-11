# RC8044: Security Version Number Mutable to Older Versions

- **Rule:** `RC8044`
- **Slug:** `svn-rollback-allowed`
- **CWE:** CWE-1328
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog, c, cpp

## What it reports

Security version number register/variable
(svn|sec_ver|rollback_*|anti_rollback) updated from input with no
monotonic compare (new >= current) on the path; C version checks using
!= or no check before accepting an image. Checked here: verilog, c,
cpp.

## Reported

```
if (we && addr==SVN) svn <= wdata;
```

## Not reported

```
if (we && addr==SVN && wdata >= svn) svn <= wdata;
```

## Suppress it

Put `rkanary: ignore RC8044` in a comment on the line, or on the line above.

