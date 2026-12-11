# RC4189: Loop with Unreachable Exit Condition

- **Rule:** `RC4189`
- **Slug:** `infinite-loop`
- **CWE:** CWE-835
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

repeat{}/while(TRUE)/for(;;)/while(1) with no reachable
break/return/stop/goto/exit; loop condition variables never written in
the body; unsigned counter compared >= 0 Checked here: r, c, cpp,
java, javascript, typescript.

## Reported

```
while (i < n) { x <- x + 1 }
```

## Not reported

```
while (i < n) { x <- x + 1; i <- i + 1 }
```

## Suppress it

Put `rkanary: ignore RC4189` in a comment on the line, or on the line above.

