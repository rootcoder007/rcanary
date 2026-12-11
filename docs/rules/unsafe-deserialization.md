# RC1005: Untrusted input is deserialized

- **Rule:** `RC1005`
- **Slug:** `unsafe-deserialization`
- **CWE:** CWE-502
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, java, php

## What it reports

readRDS(), load() or unserialize() is called on a path derived from
untrusted input.

## Reported

```
readRDS(commandArgs(TRUE)[1])
```

## Not reported

```
readRDS("model.rds")
```

## Suppress it

Put `rkanary: ignore RC1005` in a comment on the line, or on the line above.

