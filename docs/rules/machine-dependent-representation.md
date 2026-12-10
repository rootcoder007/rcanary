# RC5159: Reliance on Machine-Dependent Data Representation

- **Rule:** `RC5159`
- **Slug:** `machine-dependent-representation`
- **CWE:** CWE-1102
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

C: pointer cast to int/long/unsigned (not intptr_t/uintptr_t),
`*(uint32_t *)buf` reads of byte buffers, memcpy of structs to/from
files/sockets, `long` used for 64-bit sizes, bit-fields in on-disk
structs; R: readBin/writeBin without size= and endian= on binary
formats Checked here: r, c, cpp.

## Reported

```
n <- readBin(con, "integer", 1)
```

## Not reported

```
n <- readBin(con, "integer", 1, size = 4, endian = "little")
```

## Suppress it

Put `rcanary: ignore RC5159` in a comment on the line, or on the line above.

