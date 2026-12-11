# RC5114: Reliance on Undefined, Unspecified, or Implementation-Defined Behavior

- **Rule:** `RC5114`
- **Slug:** `reliance-on-unspecified-behavior`
- **CWE:** CWE-758
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

C/C++: shift by negative or >= width constant, signed overflow idioms
(x + 1 < x), modification and read without sequence point (i = i++),
non-void function falling off the end, char signedness reliance,
strict-aliasing pointer casts, uninitialised reads; R: $ partial
matching on lists (x$na for x$na.rm), T/F used as TRUE/FALSE,
1:length(x) / 1:nrow(x) on possibly empty input, sapply() return shape
relied on, if() on length > 1 vector Checked here: r, c, cpp.

## Reported

```
for (i in 1:length(x)) f(x[i])
```

## Not reported

```
for (i in seq_along(x)) f(x[i])
```

## Suppress it

Put `rkanary: ignore RC5114` in a comment on the line, or on the line above.

