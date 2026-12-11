# RC5112: Incorrect Ownership Assignment

- **Rule:** `RC5112`
- **Slug:** `tainted-chown`
- **CWE:** CWE-708
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, bash

## What it reports

chown/fchown/lchown/fchownat whose uid/gid argument comes from a taint
source (argv, getenv, file contents, request); Shell chown with
variable owner from input; Dockerfile COPY --chown/RUN chown giving a
non-root runtime user ownership of executables or config that should
be root-owned Checked here: c, cpp, bash.

## Reported

```
chown(path, atoi(getenv("OWNER_UID")), -1);
```

## Not reported

```
chown(path, svc_uid, svc_gid); // fixed service account
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5112` in a comment on the line, or on the line above.

