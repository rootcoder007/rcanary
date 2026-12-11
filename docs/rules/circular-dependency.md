# RC7502: Modules with Circular Dependencies

- **Rule:** `RC7502`
- **Slug:** `circular-dependency`
- **CWE:** CWE-1047
- **Severity:** note
- **Precision:** high
- **Languages:** repo

## What it reports

cycles in the module graph: repo packages importing each other via
DESCRIPTION, R files with mutual top-level dependencies, header
#include cycles, Python/JS import cycles Checked here: repo.

## Reported

```
==> src/a.h <==
#include "b.h"
==> src/b.h <==
#include "a.h"
```

## Not reported

```
==> src/a.h <==
#include "b.h"
==> src/b.h <==
int b(void);
```

## Suppress it

Put `rkanary: ignore RC7502` in a comment on the line, or on the line above.

