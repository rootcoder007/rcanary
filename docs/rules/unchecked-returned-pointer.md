# RC5072: Return of Pointer Value Outside of Expected Range

- **Rule:** `RC5072`
- **Slug:** `unchecked-returned-pointer`
- **CWE:** CWE-466
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Returned pointer can leave its buffer: function returns base + i /
&base[i] / base + off where i/off derives from a parameter or computed
length with no comparison against the buffer size in the function;
pointer returned after a search loop that can run past the end (while
(*p != c) p++; return p;) without an end check Checked here: c, cpp.

## Reported

```
char *field(char *buf, int i) { return buf + i * 16; }
```

## Not reported

```
char *field(char *buf, size_t len, size_t i) { return (i * 16 < len) ? buf + i * 16 : NULL; }
```

## Suppress it

Put `rcanary: ignore RC5072` in a comment on the line, or on the line above.

