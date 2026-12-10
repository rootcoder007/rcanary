# RC6421: Java Runtime Error Message Containing Sensitive Information

- **Rule:** `RC6421`
- **Slug:** `java-error-leak`
- **CWE:** CWE-537
- **Severity:** note
- **Precision:** medium
- **Languages:** java

## What it reports

e.printStackTrace() anywhere in non-test code; exception message/stack
trace (getMessage, getStackTrace, toString) passed to response
writers, JOptionPane, or System.out in server code. Checked here:
java.

## Reported

```
catch (SQLException e) { e.printStackTrace(); }
```

## Not reported

```
catch (SQLException e) { log.error("query failed", e); }
```

## Suppress it

Put `rcanary: ignore RC6421` in a comment on the line, or on the line above.

