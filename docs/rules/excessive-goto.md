# RC5161: Excessive Use of Unconditional Branching

- **Rule:** `RC5161`
- **Slug:** `excessive-goto`
- **CWE:** CWE-1119
- **Severity:** note
- **Precision:** high
- **Languages:** c, cpp

## What it reports

more than 3 goto statements in one function (cleanup-label gotos
counted) Checked here: c, cpp.

## Reported

```
int f(int a) { if (a == 1) goto x; if (a == 2) goto y; if (a == 3) goto x; if (a == 4) goto y; x: return 1; y: return 2; }
```

## Not reported

```
int f(int a) { if (a == 1) goto out; return 0; out: return 1; }
```

## Suppress it

Put `rcanary: ignore RC5161` in a comment on the line, or on the line above.

