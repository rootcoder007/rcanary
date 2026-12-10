# RC6427: EJB Bad Practices: Use of Java I/O

- **Rule:** `RC6427`
- **Slug:** `ejb-java-io`
- **CWE:** CWE-576
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

EJB class using java.io.File, FileInputStream, FileOutputStream,
FileReader, FileWriter, RandomAccessFile. Checked here: java.

## Reported

```
@Stateless class Svc { void f() throws Exception { new FileWriter("/tmp/x"); } }
```

## Not reported

```
@Stateless class Svc { @Resource DataSource ds; }
```

## Suppress it

Put `rcanary: ignore RC6427` in a comment on the line, or on the line above.

