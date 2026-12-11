# RC6025: Direct Request

- **Rule:** `RC6025`
- **Slug:** `missing-route-authz`
- **CWE:** CWE-425
- **Severity:** warning
- **Precision:** low
- **Languages:** python, java

## What it reports

Routes missing authorisation where siblings have it: Flask/Django view
without @login_required/permission decorator while other views in the
same blueprint/app have it; Spring @RequestMapping method without
@PreAuthorize/@Secured in a controller where others have it; Express
router route without the auth middleware used by sibling routes; Rails
controller action excluded via skip_before_action :authenticate;
plumber endpoint not covered by the auth filter (#* @preempt auth);
PHP page without the include of the auth/session check used by sibling
pages; sensitive files in web root (.bak, .sql, .env, .git/,
phpinfo.php) Checked here: python, java.

## Reported

```
@app.route("/admin/export")
def export(): return dump()
```

## Not reported

```
@app.route("/admin/export")
@login_required
def export(): return dump()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6025` in a comment on the line, or on the line above.

