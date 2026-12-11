# RC4168: Improper Check for Unusual or Exceptional Conditions

- **Rule:** `RC4168`
- **Slug:** `unchecked-return-value`
- **CWE:** CWE-754
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

aggregate plus unchecked return value: R system()/system2() status
ignored, download.file() return code ignored, try() result never
checked with inherits(., "try-error"),
file.copy/file.remove/dir.create logical result ignored when later
code depends on it; C
fread/fwrite/read/write/fclose/snprintf/pthread_* returns discarded;
aggregate of unchecked-null-return (CWE-690) Checked here: r.

## Reported

```
download.file(u, f); x <- readRDS(f)
```

## Not reported

```
if (download.file(u, f) != 0) stop("download failed"); x <- readRDS(f)
```

## Suppress it

Put `rkanary: ignore RC4168` in a comment on the line, or on the line above.

