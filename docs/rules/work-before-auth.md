# RC6023: Incorrect Behavior Order: Early Amplification

- **Rule:** `RC6023`
- **Slug:** `work-before-auth`
- **CWE:** CWE-408
- **Severity:** note
- **Precision:** low
- **Languages:** javascript, typescript

## What it reports

Expensive work before authentication: Express/Koa
app.use(express.json/urlencoded/bodyParser with limit >= 10mb or
multer) or app.post route registered before
app.use(auth|passport.authenticate); Flask/FastAPI handler that reads
request.files/parses body or runs bcrypt/scrypt/DB queries before the
login_required/Depends(auth) check; plumber filters order (#* @filter
parse before auth); Spring filter chain with heavy filters before
authentication Checked here: javascript, typescript.

## Reported

```
app.use(express.json({ limit: "50mb" })); app.use(requireAuth);
```

## Not reported

```
app.use(requireAuth); app.use(express.json({ limit: "100kb" }));
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6023` in a comment on the line, or on the line above.

