# RC8011: Improper Preservation of Consistency Between Independent Representations of Shared State

- **Rule:** `RC8011`
- **Slug:** `shared-state-inconsistency`
- **CWE:** CWE-1250
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

aggregate: HDL mirrored/shadow registers written on different
conditions than their primary (CWE-1251 child); software local caches
of remotely owned state (memoise::memoise, functools.lru_cache,
cachem) on DB/HTTP-backed functions without TTL or invalidation
Checked here: r, python.

## Reported

```
get_user <- memoise::memoise(function(id) dbGetQuery(con, q))
```

## Not reported

```
get_user <- function(id) dbGetQuery(con, q)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8011` in a comment on the line, or on the line above.

