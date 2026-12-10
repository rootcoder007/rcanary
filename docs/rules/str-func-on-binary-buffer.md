# RC5071: Addition of Data Structure Sentinel

- **Rule:** `RC5071`
- **Slug:** `str-func-on-binary-buffer`
- **CWE:** CWE-464
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Sentinel added via data: str* functions
(strlen/strcpy/strcmp/strchr/printf %s/mkChar) on a buffer filled by
read()/recv()/fread()/memcpy of binary/network data without a
length-carrying alternative (memchr/mkCharLen/std::string(buf, n)); R
rawToChar()/readChar() on untrusted raw data without checking for 0
bytes Checked here: c, cpp.

## Reported

```
n = recv(s, buf, sizeof buf - 1, 0); buf[n] = 0; if (strlen(buf) < 8) reject();
```

## Not reported

```
n = recv(s, buf, sizeof buf, 0); if (n < 8 || memchr(buf, 0, n)) reject();
```

## Suppress it

Put `rcanary: ignore RC5071` in a comment on the line, or on the line above.

