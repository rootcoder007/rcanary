# RC7503: Architecture with Number of Horizontal Layers Outside of Expected Range

- **Rule:** `RC7503`
- **Slug:** `layer-count-metric`
- **CWE:** CWE-1044
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

module dependency graph (directories/files via calls, #include,
imports) layered by topological depth; report layer count outside a
configured range (default 2..8) Checked here: repo.

## Reported

```
==> m1.py <==
import m2
==> m2.py <==
import m3
==> m3.py <==
import m4
==> m4.py <==
import m5
==> m5.py <==
import m6
==> m6.py <==
import m7
==> m7.py <==
import m8
==> m8.py <==
import m9
==> m9.py <==
import m10
==> m10.py <==
x = 1
```

## Not reported

```
==> m1.py <==
import m2
==> m2.py <==
x = 1
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7503` in a comment on the line, or on the line above.

