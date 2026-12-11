# RC4235: Excessive Halstead Complexity

- **Rule:** `RC4235`
- **Slug:** `halstead-complexity`
- **CWE:** CWE-1122
- **Severity:** note
- **Precision:** low
- **Languages:** r, c, cpp, python, java, javascript, typescript

## What it reports

Halstead volume or difficulty per function from operator/operand token
counts above configured maximum (default volume > 1000) Checked here:
r, c, cpp, python, java, javascript, typescript.

## Reported

```
y <- a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a+b-c*d/e+f-g*h/i+j-k*l/m+n-o*p/q+r-s*t/u+v-w*x/a
```

## Not reported

```
y <- a + b
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4235` in a comment on the line, or on the line above.

