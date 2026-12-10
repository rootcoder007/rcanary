# RC3006: mktemp() creates a predictable temporary name

- **Rule:** `RC3006`
- **Slug:** `predictable-temp-name`
- **CWE:** CWE-377
- **Severity:** warning
- **Precision:** high
- **Languages:** c

## What it reports

mktemp() or tmpnam() returns a predictable name; use mkstemp() or a
platform temporary file API.

## Reported

```
void f(char *t) { mktemp(t); }
```

## Not reported

```
void f(char *t) { int fd = mkstemp(t); }
```

## Suppress it

Put `rcanary: ignore RC3006` in a comment on the line, or on the line above.

