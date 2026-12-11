# RC4042: Use of Incorrect Byte Ordering

- **Rule:** `RC4042`
- **Slug:** `readbin-no-endian`
- **CWE:** CWE-198
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

AST shape: readBin()/writeBin() with what in
integer/int/numeric/double/complex (or size > 1) and no endian=
argument, in code that reads or writes a file or connection (not a raw
vector round trip) Checked here: r.

## Reported

```
hdr <- readBin(con, "integer", n = 4, size = 4)
```

## Not reported

```
hdr <- readBin(con, "integer", n = 4, size = 4, endian = "little")
```

## Suppress it

Put `rkanary: ignore RC4042` in a comment on the line, or on the line above.

