# RC6433: Array Declared Public, Final, and Static

- **Rule:** `RC6433`
- **Slug:** `public-static-final-array`
- **CWE:** CWE-582, CWE-607
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

Field declared public static final with an array type (T[] or T name[])
and non-empty initialiser. Checked here: java.

## Reported

```
public static final String[] ROLES = {"admin", "user"};
```

## Not reported

```
public static final List<String> ROLES = List.of("admin", "user");
```

## Suppress it

Put `rkanary: ignore RC6433` in a comment on the line, or on the line above.

