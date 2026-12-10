# RC4149: Not Using Complete Mediation

- **Rule:** `RC4149`
- **Slug:** `inconsistent-route-auth`
- **CWE:** CWE-638
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

in one router/file, state-changing routes (POST/PUT/DELETE, plumber
@post/@delete) that lack the auth filter/decorator/middleware applied
to sibling routes (#* @preempt, @login_required, router.use(auth));
shiny: auth checked once at session start while observeEvent handlers
performing writes never re-check Checked here: r.

## Reported

```
#* @get /edit
#* @filter auth
function() edit()
#* @post /delete
function() delete()
```

## Not reported

```
#* @get /edit
#* @filter auth
function() edit()
#* @post /delete
#* @filter auth
function() delete()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4149` in a comment on the line, or on the line above.

