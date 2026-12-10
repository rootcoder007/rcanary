# RC6429: EJB Bad Practices: Use of Class Loader

- **Rule:** `RC6429`
- **Slug:** `ejb-class-loader`
- **CWE:** CWE-578
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

EJB class calling getClassLoader(), new URLClassLoader, defineClass,
Thread.setContextClassLoader, or subclassing ClassLoader. Checked
here: java.

## Reported

```
@Stateless class Svc { void f() { getClass().getClassLoader().loadClass(n); } }
```

## Not reported

```
@Stateless class Svc { void f() { } }
```

## Suppress it

Put `rcanary: ignore RC6429` in a comment on the line, or on the line above.

