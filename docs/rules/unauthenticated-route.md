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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4072` in a comment on the line, or on the line above.

