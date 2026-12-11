# RC4247: Missing Source Correlation of Multiple Independent Data

- **Rule:** `RC4247`
- **Slug:** `checksum-same-origin`
- **CWE:** CWE-1293
- **Severity:** warning
- **Precision:** low
- **Languages:** r, bash

## What it reports

Integrity check whose reference comes from the same source as the data:
download of artifact and its checksum/signature from the same host/URL
prefix (download.file(u); download.file(paste0(u, ".sha256")); curl
url && curl url.sha256) with no independent pinned value. Checked
here: r, bash.

## Reported

```
download.file(u, f); download.file(paste0(u, ".sha256"), h)
```

## Not reported

```
download.file(u, f); stopifnot(tools::md5sum(f) == pinned_md5)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4247` in a comment on the line, or on the line above.

