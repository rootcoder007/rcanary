# RC4094: The UI Performs the Wrong Action

- **Rule:** `RC4094`
- **Slug:** `handler-action-mismatch`
- **CWE:** CWE-449
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

UI control wired to the wrong action: handler bound to a control whose
id/label means cancel|no|deny|close|back
(observeEvent(input$cancel...), onClick on a button labelled Cancel)
that calls a destructive or committing operation
(delete/remove/drop/unlink/dbExecute/DELETE/POST/submit); confirm()
result ignored before a destructive call Checked here: r.

## Reported

```
observeEvent(input$cancel, { dbExecute(con, "DELETE FROM jobs WHERE id = ?", list(id)) })
```

## Not reported

```
observeEvent(input$cancel, { removeModal() })
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4094` in a comment on the line, or on the line above.

