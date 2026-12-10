# RC4131: Suspicious Comment

- **Rule:** `RC4131`
- **Slug:** `suspicious-comment`
- **CWE:** CWE-546
- **Severity:** note
- **Precision:** medium
- **Languages:** *

## What it reports

Comments matching \b(TODO|FIXME|HACK|XXX|BUG|KLUDGE|insecure|remove
before release|temporary fix)\b. Checked here: *.

## Reported

```
# FIXME: skips auth check for now
```

## Not reported

```
# Authentication is checked in the filter above.
```

## Suppress it

Put `rcanary: ignore RC4131` in a comment on the line, or on the line above.

