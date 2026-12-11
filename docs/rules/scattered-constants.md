# RC7508: Insufficient Isolation of Symbolic Constant Definitions

- **Rule:** `RC7508`
- **Slug:** `scattered-constants`
- **CWE:** CWE-1107
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

symbolic constant definitions (#define/const/UPPER_CASE top-level
assignments/enum) spread across more than 3 non-header files instead
of a constants module/header Checked here: repo.

## Reported

```
==> src/a.c <==
#define MAX_ROWS 1000
==> src/b.c <==
#define MAX_COLS 100
==> src/c.c <==
#define MAX_LEN 10
==> src/d.c <==
#define MAX_DEPTH 5
```

## Not reported

```
==> src/const.h <==
#define MAX_ROWS 1000
==> src/a.c <==
#include "const.h"
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7508` in a comment on the line, or on the line above.

