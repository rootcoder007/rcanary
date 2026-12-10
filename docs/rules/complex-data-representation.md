# RC5157: Excessively Complex Data Representation

- **Rule:** `RC5157`
- **Slug:** `complex-data-representation`
- **CWE:** CWE-1093
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

aggregate: pointer indirection depth >= 3 (int ***), struct nesting
depth > 4, R nested list() literals or list-of-list structures deeper
than 4 Checked here: c, cpp.

## Reported

```
double ***grid;
```

## Not reported

```
double *grid; /* index i*ny*nz + j*nz + k */
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5157` in a comment on the line, or on the line above.

