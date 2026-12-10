# RC6426: EJB Bad Practices: Use of AWT Swing

- **Rule:** `RC6426`
- **Slug:** `ejb-awt-swing`
- **CWE:** CWE-575
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

EJB class (annotation or interface as above) importing or using
java.awt.* / javax.swing.*. Checked here: java.

## Reported

```
@Stateless class Svc { void f() { javax.swing.JOptionPane.showMessageDialog(null, "x"); } }
```

## Not reported

```
@Stateless class Svc { void f() { log.info("x"); } }
```

## Suppress it

Put `rcanary: ignore RC6426` in a comment on the line, or on the line above.

