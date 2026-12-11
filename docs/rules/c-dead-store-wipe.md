# RC5001: Compiler Removal of Code to Clear Buffers

- **Rule:** `RC5001`
- **Slug:** `c-dead-store-wipe`
- **CWE:** CWE-14
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

memset()/R_memset of a buffer whose name matches
key|pass|secret|token|seed followed by free() or return with no later
read in the same function (lexer: memset(X,0,..) then free(X)/return
before next X use) Checked here: c, cpp.

## Reported

```
memset(key, 0, sizeof key); return;
```

## Not reported

```
explicit_bzero(key, sizeof key); return;
```

## Suppress it

Put `rkanary: ignore RC5001` in a comment on the line, or on the line above.

