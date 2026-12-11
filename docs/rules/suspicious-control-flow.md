# RC5101: Always-Incorrect Control Flow Implementation

- **Rule:** `RC5101`
- **Slug:** `suspicious-control-flow`
- **CWE:** CWE-670
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, java, javascript, typescript, php

## What it reports

always-wrong flow shapes: C if (x); / while (x); with following block,
assignment in condition (if (a = b)), switch case fall-through without
break or [[fallthrough]], unreachable code after return/break,
identical if/else branches, duplicated else-if conditions; R if (cond)
with identical branches, code after stop()/return() in same block,
while (TRUE) with no break/return Checked here: c, cpp, java,
javascript, typescript, php.

## Reported

```
if (len > max); { return -1; }
```

## Not reported

```
if (len > max) { return -1; }
```

## Suppress it

Put `rkanary: ignore RC5101` in a comment on the line, or on the line above.

