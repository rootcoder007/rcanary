# RC5169: Incorrect Bitwise Shift of Integer

- **Rule:** `RC5169`
- **Slug:** `bad-shift-count`
- **CWE:** CWE-1335
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, java, javascript, typescript, csharp, r

## What it reports

Shift with literal count < 0 or >= bit width of the left operand type
(1 << 32 on int, 1 << 31 on signed int); shift count from untrusted
input without range check; R bitwShiftL/bitwShiftR with n > 31 or
negative; Python << with negative literal. Checked here: c, cpp, java,
javascript, typescript, csharp, r.

## Reported

```
uint32_t m = 1 << 32;
```

## Not reported

```
uint64_t m = (uint64_t) 1 << 32;
```

## Suppress it

Put `rkanary: ignore RC5169` in a comment on the line, or on the line above.

