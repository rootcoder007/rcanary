# RC5058: Unexpected Status Code or Return Value

- **Rule:** `RC5058`
- **Slug:** `ignored-status-return`
- **CWE:** CWE-394
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Legitimate but unexpected return values not handled: C
read()/recv()/fread()/write()/send() result only compared to -1/<0
(short count ignored) before using the full length; snprintf() return
not compared to buffer size; Java InputStream.read(byte[]) /
File.delete()/mkdir()/renameTo()/createNewFile() boolean or count
ignored (SpotBugs RV_RETURN_VALUE_IGNORED); Python os.write() count
ignored; Go n from io.Reader.Read ignored while err checked Checked
here: c, cpp.

## Reported

```
if (read(fd, hdr, sizeof hdr) < 0) fail(); parse(hdr, sizeof hdr);
```

## Not reported

```
ssize_t n = read(fd, hdr, sizeof hdr); if (n != (ssize_t) sizeof hdr) fail(); parse(hdr, sizeof hdr);
```

## Suppress it

Put `rcanary: ignore RC5058` in a comment on the line, or on the line above.

