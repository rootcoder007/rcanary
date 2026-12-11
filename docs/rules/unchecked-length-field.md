# RC5009: Improper Handling of Length Parameter Inconsistency

- **Rule:** `RC5009`
- **Slug:** `unchecked-length-field`
- **CWE:** CWE-130
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, go, rust, r

## What it reports

A length field decoded from input (ntohl/ntohs/be32toh/le32toh; Go
binary.BigEndian.Uint32; Rust u32::from_be_bytes; R readBin(con,
'integer') result) used as size for
memcpy/malloc/read/slice/readBin(n=)/readChar(nchars=) with no
comparison against the remaining buffer or file length Checked here:
c, cpp, go, rust, r.

## Reported

```
n <- readBin(con, "integer", size = 4); body <- readBin(con, "raw", n = n)
```

## Not reported

```
n <- readBin(con, "integer", size = 4); stopifnot(n >= 0, n <= remaining); body <- readBin(con, "raw", n = n)
```

## Suppress it

Put `rkanary: ignore RC5009` in a comment on the line, or on the line above.

