# RC5021: Unsigned to Signed Conversion Error

- **Rule:** `RC5021`
- **Slug:** `unsigned-to-int`
- **CWE:** CWE-196
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, java, go

## What it reports

C: int/long declaration or (int) cast initialised from
strlen()/fread()/sizeof/wcslen()/a size_t or unsigned-returning call;
Java (int) of a long from Files.size/available; Go int32()/int() of
uint64 from binary decoding Checked here: c, cpp, java, go.

## Reported

```
int n = strlen(s);
```

## Not reported

```
size_t n = strlen(s);
```

## Suppress it

Put `rcanary: ignore RC5021` in a comment on the line, or on the line above.

