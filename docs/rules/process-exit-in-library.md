# RC6407: J2EE Bad Practices: Use of System.exit()

- **Rule:** `RC6407`
- **Slug:** `process-exit-in-library`
- **CWE:** CWE-382
- **Severity:** error
- **Precision:** high
- **Languages:** java, r

## What it reports

Process termination from library/container code: Java
System.exit()/Runtime.getRuntime().exit()/halt() in classes extending
HttpServlet/Filter or annotated @Controller/@Service/@Stateless; R
q()/quit() in package R/ code; C/C++ exit()/_exit()/abort() in an R
package's src/ (R CMD check also flags) Checked here: java, r.

## Reported

```
if (cfg == null) System.exit(1);
```

## Not reported

```
if (cfg == null) throw new ServletException("missing config");
```

## Suppress it

Put `rcanary: ignore RC6407` in a comment on the line, or on the line above.

