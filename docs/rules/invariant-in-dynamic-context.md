# RC7017: Use of Invariant Value in Dynamically Changing Context

- **Rule:** `RC7017`
- **Slug:** `invariant-in-dynamic-context`
- **CWE:** CWE-344
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript, java, json

## What it reports

Environment-specific values hardcoded: literal absolute paths
(/home/<user>, C:\\Users\\), literal hostnames/IPs for services, fixed
salts/keys shared across deployments, DEBUG=True /
NODE_ENV='development' in committed config. Checked here: r, python,
javascript, typescript, java, json.

## Reported

```
con <- dbConnect(Postgres(), host = "10.0.0.12")
```

## Not reported

```
con <- dbConnect(Postgres(), host = Sys.getenv("DB_HOST"))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7017` in a comment on the line, or on the line above.

