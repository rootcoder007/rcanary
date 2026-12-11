# RC4142: Client-Side Enforcement of Server-Side Security

- **Rule:** `RC4142`
- **Slug:** `client-side-only-enforcement`
- **CWE:** CWE-602
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

shiny: control disabled/hidden via shinyjs::disable()/hide() or
conditionalPanel() while the server observeEvent(input$x) body has no
req()/validate()/role check for the same action; HTML/JS: form
constraint (maxlength, pattern, disabled, readonly, JS validate()) on
a field whose server handler reads it without a check. Aggregates
client-side-auth (CWE-603). Checked here: r.

## Reported

```
shinyjs::disable("delete")
observeEvent(input$delete, dbExecute(con, q))
```

## Not reported

```
shinyjs::disable("delete")
observeEvent(input$delete, { req(is_admin(session)); dbExecute(con, q) })
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4142` in a comment on the line, or on the line above.

