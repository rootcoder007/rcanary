# RC5016: Reliance on Data/Memory Layout

- **Rule:** `RC5016`
- **Slug:** `type-pun-buffer`
- **CWE:** CWE-188
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Cast of a byte buffer to a wider pointer type and dereference:
(uint32_t *) buf, (int *) RAW(x), *(double *)(p + k);
fwrite/fread/memcpy of a whole struct (&s, sizeof s) to/from a file or
socket; reliance on padding/alignment/endianness Checked here: c, cpp.

## Reported

```
uint32_t n = *(uint32_t *) (RAW(x) + 4);
```

## Not reported

```
uint32_t n; memcpy(&n, RAW(x) + 4, 4); n = le32toh(n);
```

## Suppress it

Put `rkanary: ignore RC5016` in a comment on the line, or on the line above.

