# RC4252: Incorrect Parsing of Numbers with Different Radices

- **Rule:** `RC4252`
- **Slug:** `ambiguous-radix-parse`
- **CWE:** CWE-1389
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, python, javascript, typescript, r

## What it reports

Untrusted numeric strings parsed with radix auto-detection: R
as.numeric/as.integer (accept "0x..") on request data, strtoi(x,
base=8|16) misuse; C strtol/strtoul(s, NULL, 0); Python int(x, 0); JS
parseInt(x) without radix. Checked here: c, cpp, python, javascript,
typescript, r.

## Reported

```
n = strtol(s, NULL, 0);
```

## Not reported

```
n = strtol(s, NULL, 10);
```

## Suppress it

Put `rkanary: ignore RC4252` in a comment on the line, or on the line above.

