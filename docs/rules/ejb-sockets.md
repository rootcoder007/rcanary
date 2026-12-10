# RC6428: EJB Bad Practices: Use of Sockets

- **Rule:** `RC6428`
- **Slug:** `ejb-sockets`
- **CWE:** CWE-577
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

EJB class creating ServerSocket, or Socket/DatagramSocket listening or
multicasting. Checked here: java.

## Reported

```
@Stateless class Svc { void f() throws Exception { new ServerSocket(8080); } }
```

## Not reported

```
@Stateless class Svc { void f() { } }
```

## Suppress it

Put `rcanary: ignore RC6428` in a comment on the line, or on the line above.

