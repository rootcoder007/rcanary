# RC6448: Runtime Resource Management Control Element in a Component Built to Run on Application Servers

- **Rule:** `RC6448`
- **Slug:** `app-server-lowlevel-resource`
- **CWE:** CWE-1065
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

classes annotated @Stateless/@Stateful/@Singleton/@MessageDriven or
extending HttpServlet/EJB that call new Thread, Executors.new*,
System.exit, java.io.File/FileInputStream, ServerSocket/Socket
directly Checked here: java.

## Reported

```
@Stateless class Job { void run() { new Thread(r).start(); } }
```

## Not reported

```
@Stateless class Job { @Resource ManagedExecutorService ex; void run() { ex.submit(r); } }
```

## Suppress it

Put `rkanary: ignore RC6448` in a comment on the line, or on the line above.

