# RC6403: J2EE Bad Practices: Direct Management of Connections

- **Rule:** `RC6403`
- **Slug:** `j2ee-direct-connection`
- **CWE:** CWE-245
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

Java: DriverManager.getConnection( called in a class extending
HttpServlet / annotated @WebServlet/@Stateless/@Stateful, or in a
project with web.xml/ejb-jar.xml. Checked here: java.

## Reported

```
Connection c = DriverManager.getConnection(url, u, p);
```

## Not reported

```
Connection c = dataSource.getConnection();
```

## Suppress it

Put `rkanary: ignore RC6403` in a comment on the line, or on the line above.

