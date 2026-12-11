# RC6408: J2EE Bad Practices: Direct Use of Threads

- **Rule:** `RC6408`
- **Slug:** `thread-in-servlet`
- **CWE:** CWE-383
- **Severity:** note
- **Precision:** high
- **Languages:** java

## What it reports

Direct thread management in J2EE components: new
Thread(...)/Thread.start()/Executors.new*() inside classes extending
HttpServlet/Filter/annotated
@Stateless/@Stateful/@MessageDriven/@WebServlet Checked here: java.

## Reported

```
protected void doPost(HttpServletRequest req, HttpServletResponse res) { new Thread(() -> process(req)).start(); }
```

## Not reported

```
protected void doPost(HttpServletRequest req, HttpServletResponse res) { managedExecutor.submit(() -> process(req)); }
```

## Suppress it

Put `rkanary: ignore RC6408` in a comment on the line, or on the line above.

