# RC5158: Loop Condition Value Update within the Loop

- **Rule:** `RC5158`
- **Slug:** `loop-var-modified-in-body`
- **CWE:** CWE-1095
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, java, javascript, typescript, r, python

## What it reports

for-loop counter/iteration variable assigned inside the loop body
(C/Java for(;;) counter, Python for-target or the iterated list
mutated, R for (i in x) { i <- ... }); while-loops not reported
Checked here: c, cpp, java, javascript, typescript, r, python.

## Reported

```
for (i = 0; i < n; i++) { if (skip) i++; }
```

## Not reported

```
for (i = 0; i < n; i++) { if (skip) continue; }
```

## Suppress it

Put `rcanary: ignore RC5158` in a comment on the line, or on the line above.

