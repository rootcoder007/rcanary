# RC5080: Omitted Break Statement in Switch

- **Rule:** `RC5080`
- **Slug:** `switch-fallthrough`
- **CWE:** CWE-484
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, java, javascript, typescript, csharp

## What it reports

Inside a switch body, a case/default label preceded by non-empty
statements whose last statement is not
break/return/continue/goto/throw/[[fallthrough]]/a fallthrough
comment. R switch() has no implicit fallthrough. Checked here: c, cpp,
java, javascript, typescript, csharp.

## Reported

```
case 1: n++; case 2: n += 2; break;
```

## Not reported

```
case 1: n++; break; case 2: n += 2; break;
```

## Suppress it

Put `rcanary: ignore RC5080` in a comment on the line, or on the line above.

