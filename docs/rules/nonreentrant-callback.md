# RC5163: Unintended Reentrant Invocation of Non-reentrant Code Via Nested Calls

- **Rule:** `RC5163`
- **Slug:** `nonreentrant-callback`
- **CWE:** CWE-1265
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Function that uses non-reentrant state (static local buffer, strtok,
asctime, getpwnam, global scratch) and inside that region calls a
function-pointer parameter, a user callback, or
Rf_eval/R_tryEval/R_forceAndCall (which can re-enter the same
function). Checked here: c, cpp.

## Reported

```
static char buf[64]; void f(SEXP cb, SEXP env) { strcpy(buf, "x"); Rf_eval(cb, env); use(buf); }
```

## Not reported

```
void f(SEXP cb, SEXP env) { char buf[64]; strcpy(buf, "x"); Rf_eval(cb, env); use(buf); }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5163` in a comment on the line, or on the line above.

