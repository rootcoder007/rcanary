# RC4216: Invocation of a Control Element at an Unnecessarily Deep Horizontal Layer

- **Rule:** `RC4216`
- **Slug:** `layer-skip-call`
- **CWE:** CWE-1054
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

user declares ordered layers in rkanary config (path globs -> layer);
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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4216` in a comment on the line, or on the line above.

