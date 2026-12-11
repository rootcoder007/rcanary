# RC6425: EJB Bad Practices: Use of Synchronization Primitives

- **Rule:** `RC6425`
- **Slug:** `ejb-synchronization`
- **CWE:** CWE-574
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

In classes annotated @Stateless/@Stateful/@Singleton/@MessageDriven or
implementing SessionBean/EntityBean: synchronized keyword,
wait()/notify(), java.util.concurrent.locks usage. Checked here: java.

## Reported

```
@Stateless public class Svc { public synchronized void run() {} }
```

## Not reported

```
@Stateless public class Svc { public void run() {} }
```

## Suppress it

Put `rkanary: ignore RC6425` in a comment on the line, or on the line above.

