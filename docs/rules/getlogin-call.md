# RC5082: Use of getlogin() in Multithreaded Application

- **Rule:** `RC5082`
- **Slug:** `getlogin-call`
- **CWE:** CWE-558
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

Call to getlogin() (or cuserid()) in any translation unit; error when
the file or package also uses
pthreads/OpenMP/RcppParallel/std::thread. Suggest getlogin_r() or
getpwuid_r(geteuid()). Checked here: c, cpp.

## Reported

```
const char *u = getlogin();
```

## Not reported

```
char u[256]; getlogin_r(u, sizeof u);
```

## Suppress it

Put `rcanary: ignore RC5082` in a comment on the line, or on the line above.

