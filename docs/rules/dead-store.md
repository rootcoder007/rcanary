# RC4135: Assignment to Variable without Use

- **Rule:** `RC4135`
- **Slug:** `dead-store`
- **CWE:** CWE-563
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

R: reaching-definitions on the CFG: a local assignment whose definition
reaches no use before redefinition or function exit (excluding <<-,
assign into env, and names used via get()/environment()). C: same on
simple locals. Checked here: r.

## Reported

```
f <- function(x) { y <- x * 2; x + 1 }
```

## Not reported

```
f <- function(x) { y <- x * 2; y + 1 }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4135` in a comment on the line, or on the line above.

