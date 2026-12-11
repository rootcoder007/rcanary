# RC5146: Use of Expired File Descriptor

- **Rule:** `RC5146`
- **Slug:** `use-after-close`
- **CWE:** CWE-910
- **Severity:** error
- **Precision:** high
- **Languages:** r, c, cpp, python

## What it reports

close(fd)/fclose(fp)/closedir (C), close(con) (R), f.close() (Python)
followed on a CFG path by read/write/seek on the same handle Checked
here: r, c, cpp, python.

## Reported

```
close(con); readLines(con)
```

## Not reported

```
x <- readLines(con); close(con)
```

## Suppress it

Put `rkanary: ignore RC5146` in a comment on the line, or on the line above.

