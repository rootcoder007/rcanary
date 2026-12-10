# RC4072: Missing Authentication for Critical Functionality

- **Rule:** `RC4072`
- **Slug:** `unauthenticated-route`
- **CWE:** CWE-306
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Route inventory: state-changing routes (POST/PUT/DELETE, names
containing admin/delete/upload/exec/config) with no auth
decorator/filter/middleware/dependency in scope (plumber #* @filter,
@login_required, Depends(auth), app.use(auth), @PreAuthorize). Checked
here: r, python.

## Reported

```
#* @post /admin/reset
function() reset_all()
```

## Not reported

```
#* @filter auth
function(req, res) { if (!authorised(req)) { res$status <- 401; return(list()) }; plumber::forward() }
#* @post /admin/reset
function() reset_all()
```

## Suppress it

Put `rcanary: ignore RC4072` in a comment on the line, or on the line above.

