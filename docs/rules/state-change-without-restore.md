# RC4261: Incomplete Data/State Propagation

- **Rule:** `RC4261`
- **Slug:** `state-change-without-restore`
- **CWE:** CWE-1475
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

Aggregate: R global state changed without restore
(options()/par()/Sys.setenv()/setwd()/Sys.setlocale() without on.exit
restore; setwd covered by RC2001); C errors not propagated (return
values of security-relevant calls ignored, CWE-252). Checked here: r.

## Reported

```
options(warn = 2); run()
```

## Not reported

```
old <- options(warn = 2); on.exit(options(old)); run()
```

## Suppress it

Put `rkanary: ignore RC4261` in a comment on the line, or on the line above.

