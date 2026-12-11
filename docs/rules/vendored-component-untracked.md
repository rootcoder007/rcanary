# RC4249: Reliance on Component That is Not Updateable

- **Rule:** `RC4249`
- **Slug:** `vendored-component-untracked`
- **CWE:** CWE-1329
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

Aggregate of firmware-no-update-path (CWE-1277) plus vendored
third-party code with no recorded upstream version: directories under
src/ or vendor/ containing third-party sources without a
version/commit record (inst/COPYRIGHTS, VENDOR manifest, vendor.sh
pin). Checked here: repo.

## Reported

```
int zlib_stub(void) { return 0; }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4249` in a comment on the line, or on the line above.

