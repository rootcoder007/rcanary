# RC6024: Insufficient Resource Pool

- **Rule:** `RC6024`
- **Slug:** `undersized-pool`
- **CWE:** CWE-410
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript, go, properties

## What it reports

Undersized pools for server code: DB pool max size literal 1
(pool::dbPool(maxSize = 1), SQLAlchemy pool_size=1, HikariCP
maximumPoolSize=1, pg Pool({max: 1}), Go db.SetMaxOpenConns(1)) in
code serving concurrent requests;
ThreadPoolExecutor(max_workers=1)/Executors.newFixedThreadPool(1) in
request handlers; plumber/shiny app with long blocking handlers and no
future/promises Checked here: r, python, javascript, typescript, go,
properties.

## Reported

```
pool <- pool::dbPool(RPostgres::Postgres(), maxSize = 1)
```

## Not reported

```
pool <- pool::dbPool(RPostgres::Postgres(), maxSize = 10)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6024` in a comment on the line, or on the line above.

