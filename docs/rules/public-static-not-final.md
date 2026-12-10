# RC6419: Public Static Field Not Marked Final

- **Rule:** `RC6419`
- **Slug:** `public-static-not-final`
- **CWE:** CWE-500
- **Severity:** warning
- **Precision:** high
- **Languages:** java, csharp

## What it reports

Field declared public static without final (Java) / readonly or const
(C#). Checked here: java, csharp.

## Reported

```
public static String ADMIN = "root";
```

## Not reported

```
public static final String ADMIN = "root";
```

## Suppress it

Put `rcanary: ignore RC6419` in a comment on the line, or on the line above.

