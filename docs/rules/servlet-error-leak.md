# RC6420: Servlet Runtime Error Message Containing Sensitive Information

- **Rule:** `RC6420`
- **Slug:** `servlet-error-leak`
- **CWE:** CWE-536
- **Severity:** warning
- **Precision:** medium
- **Languages:** java

## What it reports

In servlet doGet/doPost/service: catch blocks that write
e.getMessage()/e.toString()/printStackTrace(response.getWriter()) to
the response; web.xml with no <error-page> for java.lang.Throwable /
500. Checked here: java.

## Reported

```
catch (Exception e) { response.getWriter().println(e.getMessage()); }
```

## Not reported

```
catch (Exception e) { log.error("request failed", e); response.sendError(500); }
```

## Suppress it

Put `rcanary: ignore RC6420` in a comment on the line, or on the line above.

