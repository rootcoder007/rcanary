# RC5097: Use of a Non-reentrant Function in a Concurrent Context

- **Rule:** `RC5097`
- **Slug:** `non-reentrant-in-thread`
- **CWE:** CWE-663
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

calls to non-reentrant functions (strtok, localtime, gmtime, asctime,
ctime, rand, getpwnam, getenv/setenv, readdir, strerror,
gethostbyname, tmpnam) inside functions run by
pthread_create/std::thread/OpenMP parallel regions or installed by
signal()/sigaction(); R-package specific: any R API call (Rf_*,
Rprintf, allocVector, PROTECT, REAL on new objects, Rf_error) inside
an OpenMP parallel region or worker thread Checked here: c, cpp.

## Reported

```
#pragma omp parallel for
for (i = 0; i < n; i++) t[i] = localtime(&s[i])->tm_hour;
```

## Not reported

```
#pragma omp parallel for
for (i = 0; i < n; i++) { struct tm b; localtime_r(&s[i], &b); t[i] = b.tm_hour; }
```

## Suppress it

Put `rkanary: ignore RC5097` in a comment on the line, or on the line above.

