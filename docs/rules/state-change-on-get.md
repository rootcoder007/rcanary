# RC4158: Trusting HTTP Permission Methods on the Server Side

- **Rule:** `RC4158`
- **Slug:** `state-change-on-get`
- **CWE:** CWE-650
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

GET route handlers (plumber #* @get, Flask methods GET/default, Express
app.get, Spring @GetMapping, doGet) that call state-changing
operations: dbExecute/INSERT/UPDATE/DELETE SQL,
file.remove/unlink/writeLines/saveRDS, ORM save/delete/commit Checked
here: r, python, javascript, typescript.

## Reported

```
#* @get /delete
function(id) dbExecute(con, "DELETE FROM t WHERE id = ?", list(id))
```

## Not reported

```
#* @post /delete
function(id) dbExecute(con, "DELETE FROM t WHERE id = ?", list(id))
```

## Suppress it

Put `rkanary: ignore RC4158` in a comment on the line, or on the line above.

