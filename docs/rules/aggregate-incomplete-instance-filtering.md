# RC4181: Incomplete Filtering of One or More Instances of Special Elements

- **Rule:** `RC4181`
- **Slug:** `aggregate-incomplete-instance-filtering`
- **CWE:** CWE-792
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

aggregate of single-replace-sanitizer (CWE-793) and single-pass-strip
(CWE-794) Checked here: r.

## Reported

```
q <- sub("'", "", input$q)
```

## Not reported

```
q <- DBI::dbQuoteString(con, input$q)
```

## Suppress it

Put `rcanary: ignore RC4181` in a comment on the line, or on the line above.

