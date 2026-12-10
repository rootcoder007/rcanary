# RC5026: Failure to Handle Missing Parameter

- **Rule:** `RC5026`
- **Slug:** `format-arg-count`
- **CWE:** CWE-234
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

printf-family call
(printf/Rprintf/REprintf/snprintf/Rf_error/Rf_warning/fprintf) with a
literal format whose conversion-specifier count (excluding %%; *
counts as one) differs from the number of variadic arguments; va_arg
loops without a count/sentinel Checked here: c, cpp.

## Reported

```
Rprintf("%d of %d\n", i);
```

## Not reported

```
Rprintf("%d of %d\n", i, n);
```

## Suppress it

Put `rcanary: ignore RC5026` in a comment on the line, or on the line above.

