# RC4184: Only Filtering Special Elements Relative to a Marker

- **Rule:** `RC4184`
- **Slug:** `marker-relative-filter`
- **CWE:** CWE-796
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

validation looks only at text after/before a marker (sub('.*\\.', '',
f), tools::file_ext(), split on '?', '/', '.', last element) while the
sink uses the full tainted value Checked here: r.

## Reported

```
if (tools::file_ext(f) == "png") file.copy(f, www)
```

## Not reported

```
if (identical(tolower(tools::file_ext(f)), "png") && is_png(f)) file.copy(f, file.path(www, paste0(id, ".png")))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4184` in a comment on the line, or on the line above.

