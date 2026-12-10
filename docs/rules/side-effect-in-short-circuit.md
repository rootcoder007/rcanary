# RC5120: Incorrect Short Circuit Evaluation

- **Rule:** `RC5120`
- **Slug:** `side-effect-in-short-circuit`
- **CWE:** CWE-768
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, java, javascript, typescript, r

## What it reports

right operand of && / || (R && ||) contains a side effect: ++/--,
assignment, or call to free/fclose/close/write/realloc/malloc or an R
function with <- inside Checked here: c, cpp, java, javascript,
typescript, r.

## Reported

```
if (p && (n++ > 0)) use(p);
```

## Not reported

```
n++; if (p && n > 0) use(p);
```

## Suppress it

Put `rcanary: ignore RC5120` in a comment on the line, or on the line above.

