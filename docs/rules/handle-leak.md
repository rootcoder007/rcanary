# RC5123: Missing Release of File Descriptor or Handle after Effective Lifetime

- **Rule:** `RC5123`
- **Slug:** `handle-leak`
- **CWE:** CWE-775
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, python, r

## What it reports

fd/handle subset of resource-leak: open/fopen/socket/opendir/popen
without close/fclose/closedir/pclose on every path; R
file/url/gzfile/pipe/socketConnection without close or
on.exit(close()); Python open() not in with Checked here: c, cpp,
python, r.

## Reported

```
FILE *f = fopen(p, "r"); if (!ok) return -1;
```

## Not reported

```
FILE *f = fopen(p, "r"); if (!ok) { fclose(f); return -1; }
```

## Suppress it

Put `rcanary: ignore RC5123` in a comment on the line, or on the line above.

