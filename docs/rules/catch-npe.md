# RC6410: Use of NullPointerException Catch to Detect NULL Pointer Dereference

- **Rule:** `RC6410`
- **Slug:** `catch-npe`
- **CWE:** CWE-395
- **Severity:** warning
- **Precision:** high
- **Languages:** java, csharp

## What it reports

catch (NullPointerException e) in Java; catch (NullReferenceException)
in C# Checked here: java, csharp.

## Reported

```
try { name = user.getName(); } catch (NullPointerException e) { name = ""; }
```

## Not reported

```
name = user == null ? "" : user.getName();
```

## Suppress it

Put `rkanary: ignore RC6410` in a comment on the line, or on the line above.

