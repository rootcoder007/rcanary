# RC4627: Use of Obsolete Function

- **Rule:** `RC4627`
- **Slug:** `obsolete-function`
- **CWE:** CWE-477
- **Severity:** note
- **Precision:** high
- **Languages:** c, cpp

## What it reports

C: gets (RC3001), bcopy/bzero/bcmp/index/rindex, usleep,
gethostbyname/gethostbyaddr/inet_addr/inet_ntoa, asctime/ctime, tmpnam
(RC3006), sigset, vfork, utime, getwd, rand/srand for non-test code; R
C API: non-API/removed entry points flagged by R CMD check (SETLENGTH,
SET_TRUELENGTH, DATAPTR, STRING_PTR, VECTOR_PTR, Rf_isFrame,
R_lsInternal, Rf_allocSExp etc.); R: deprecated base/utils functions
(Sys.putenv, is.real, .find.package, .path.package, mem.limits) and
lifecycle-defunct calls declared via .Deprecated/.Defunct in Imports
packages Checked here: c, cpp.

## Reported

```
SEXP *p = STRING_PTR(x);
```

## Not reported

```
const SEXP *p = STRING_PTR_RO(x);
```

## Suppress it

Put `rcanary: ignore RC4627` in a comment on the line, or on the line above.

