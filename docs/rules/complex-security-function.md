# RC4148: Unnecessary Complexity in Protection Mechanism (Not Using 'Economy of Mechanism')

- **Rule:** `RC4148`
- **Slug:** `complex-security-function`
- **CWE:** CWE-637
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

cyclomatic complexity (R cyclocomp, C/C++ CFG) above a threshold (e.g.
15) in functions named or tagged as protection mechanisms (*auth*,
*verify*, *sanitize*, *escape*, *crypt*, *sign*, *perm*) Checked here:
r.

## Reported

```
check_access <- function(u, r) { if (a) 1; if (b) 2; if (c) 3; if (d) 4; if (e) 5; if (f) 6; if (g) 7; if (h) 8; if (i) 9; if (j) 10; if (k) 11; if (l) 12; if (m) 13; if (n) 14; if (o) 15; if (p) 16 }
```

## Not reported

```
check_access <- function(u, r) r %in% roles_of(u)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4148` in a comment on the line, or on the line above.

