# RC4216: Invocation of a Control Element at an Unnecessarily Deep Horizontal Layer

- **Rule:** `RC4216`
- **Slug:** `layer-skip-call`
- **CWE:** CWE-1054
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

user declares ordered layers in rcanary config (path globs -> layer);
flag calls/imports from layer N into layer N+2 or deeper unless target
is marked as utility layer Checked here: r.

## Reported

```
output$t <- renderTable(DBI::dbGetQuery(con, "SELECT * FROM t"))
```

## Not reported

```
output$t <- renderTable(service_list_items())
```

## Suppress it

Put `rcanary: ignore RC4216` in a comment on the line, or on the line above.

