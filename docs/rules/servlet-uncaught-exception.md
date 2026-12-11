# RC6439: Uncaught Exception in Servlet

- **Rule:** `RC6439`
- **Slug:** `servlet-uncaught-exception`
- **CWE:** CWE-600
- **Severity:** note
- **Precision:** low
- **Languages:** java

## What it reports

Servlet doGet/doPost/service methods declaring throws
ServletException/IOException/Exception whose body has calls outside
any try/catch, combined with web.xml lacking an <error-page> for
java.lang.Throwable or 500. Checked here: java.

## Reported

```
protected void doGet(HttpServletRequest q, HttpServletResponse r) throws IOException { r.getWriter().print(db.query(q)); }
```

## Not reported

```
protected void doGet(HttpServletRequest q, HttpServletResponse r) throws IOException { try { r.getWriter().print(db.query(q)); } catch (Exception e) { r.sendError(500); } }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6439` in a comment on the line, or on the line above.

