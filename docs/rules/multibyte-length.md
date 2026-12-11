# RC5011: Incorrect Calculation of Multi-Byte String Length

- **Rule:** `RC5011`
- **Slug:** `multibyte-length`
- **CWE:** CWE-135
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, javascript, typescript

## What it reports

C: malloc/calloc/new sized by wcslen()/wcslen()+1 without *
sizeof(wchar_t), or strlen() used to size a wide buffer; JS/TS:
Buffer.alloc(s.length) / new Uint8Array(s.length) later filled by
write(s)/TextEncoder.encode(s) (bytes > chars); R: nchar(x) (chars)
used as a byte count in writeChar(nchars=)/substr on useBytes or
rawToChar(x[1:nchar()]) Checked here: c, cpp, javascript, typescript.

## Reported

```
wchar_t *d = malloc(wcslen(s) + 1); wcscpy(d, s);
```

## Not reported

```
wchar_t *d = malloc((wcslen(s) + 1) * sizeof(wchar_t)); wcscpy(d, s);
```

## Suppress it

Put `rkanary: ignore RC5011` in a comment on the line, or on the line above.

