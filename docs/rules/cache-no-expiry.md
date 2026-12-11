# RC4260: Improper Expiration of Cached Data

- **Rule:** `RC4260`
- **Slug:** `cache-no-expiry`
- **CWE:** CWE-1473
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Caches without expiry: memoise::memoise() of functions doing
network/auth calls with default cache (no cachem max_age);
cachem::cache_mem()/cache_disk() without max_age; functools.lru_cache
on fetchers; HTTP responses for authenticated routes without
Cache-Control headers. Checked here: r, python.

## Reported

```
get_token <- memoise::memoise(fetch_token)
```

## Not reported

```
get_token <- memoise::memoise(fetch_token, cache = cachem::cache_mem(max_age = 300))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4260` in a comment on the line, or on the line above.

