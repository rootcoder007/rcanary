# RC5006: Buffer Over-read

- **Rule:** `RC5006`
- **Slug:** `buffer-overread-length`
- **CWE:** CWE-126
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

memcpy/memmove/memcmp/fwrite/send/Rf_mkCharLen whose length argument is
a value read from input (ntohl/ntohs/be32toh/n2s macros, fread into a
header field, INTEGER(arg)[k]) and is not compared with the source
buffer size in the function (Heartbleed shape) Checked here: c, cpp.

## Reported

```
memcpy(out, pkt + 4, ntohs(hdr->len));
```

## Not reported

```
uint16_t n = ntohs(hdr->len); if (n > pktlen - 4) return -1; memcpy(out, pkt + 4, n);
```

## Suppress it

Put `rcanary: ignore RC5006` in a comment on the line, or on the line above.

