# RC4106: Incorrect Block Delimitation

- **Rule:** `RC4106`
- **Slug:** `misleading-indentation`
- **CWE:** CWE-483
- **Severity:** note
- **Precision:** medium
- **Languages:** c, cpp, java, javascript, typescript, r

## What it reports

if/else/for/while body without braces followed by a further statement
on the next line at the same (deeper-than-header) indentation as the
body (gcc -Wmisleading-indentation shape); R: `if (c) a; b` on one
line. Checked here: c, cpp, java, javascript, typescript, r.

## Reported

```
if (bad)
  cleanup(); free(p);
```

## Not reported

```
if (bad) {
  cleanup(); free(p);
}
```

## Suppress it

Put `rkanary: ignore RC4106` in a comment on the line, or on the line above.

