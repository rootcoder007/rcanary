# RC6414: Critical Public Variable Without Final Modifier

- **Rule:** `RC6414`
- **Slug:** `public-mutable-field`
- **CWE:** CWE-493
- **Severity:** note
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

public (non-static) field without final/readonly whose name matches
price|limit|max|min|admin|role|password|key|secret|token or any public
mutable field in a security package. Checked here: java, csharp.

## Reported

```
public String role;
```

## Not reported

```
private String role;
```

## Suppress it

Put `rcanary: ignore RC6414` in a comment on the line, or on the line above.

