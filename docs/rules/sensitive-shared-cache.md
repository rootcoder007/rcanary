# RC4124: Use of Cache Containing Sensitive Information

- **Rule:** `RC4124`
- **Slug:** `sensitive-shared-cache`
- **CWE:** CWE-524
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

Disk/shared caches holding secrets: memoise::memoise(f, cache =
cachem::cache_disk(dir)) or cache_filesystem(dir) where dir is under
/tmp, getwd() or a shared path and f returns/takes secret-named values
or tokens (httr oauth cache = TRUE in project dir, gargle cache in
repo); Python diskcache/joblib.Memory on /tmp with token functions.
Checked here: r.

## Reported

```
get_token_m <- memoise::memoise(get_token, cache = cachem::cache_disk("/tmp/c"))
```

## Not reported

```
get_token_m <- memoise::memoise(get_token, cache = cachem::cache_mem())
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4124` in a comment on the line, or on the line above.

