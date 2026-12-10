# RC4160: Exposure of Resource to Wrong Sphere

- **Rule:** `RC4160`
- **Slug:** `server-binds-all-interfaces`
- **CWE:** CWE-668, CWE-1327
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, c, cpp, yaml

## What it reports

servers bound to all interfaces: shiny::runApp(host = "0.0.0.0"),
plumber pr_run/plumb()$run(host = "0.0.0.0"),
httpuv::startServer("0.0.0.0", ...), Rserve remote enable, Flask
run(host="0.0.0.0"), bind to INADDR_ANY in C; plus aggregate of
RC2001, RC1012, RC1013 and compose ports without 127.0.0.1 Checked
here: r, python, c, cpp, yaml.

## Reported

```
plumber::pr_run(pr, host = "0.0.0.0", port = 8000)
```

## Not reported

```
plumber::pr_run(pr, host = "127.0.0.1", port = 8000)
```

## Suppress it

Put `rcanary: ignore RC4160` in a comment on the line, or on the line above.

