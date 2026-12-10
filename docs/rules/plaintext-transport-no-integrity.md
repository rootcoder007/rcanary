# RC6018: Missing Support for Integrity Check

- **Rule:** `RC6018`
- **Slug:** `plaintext-transport-no-integrity`
- **CWE:** CWE-353
- **Severity:** warning
- **Precision:** medium
- **Languages:** dockerfile, bash, python, yaml

## What it reports

Transport without integrity: plaintext/no-MAC protocols used for data
or code: URLs with http://, ftp://, tftp:// (non-localhost) in
download/fetch calls (download.file, urllib/requests.get, fetch,
curl/wget in RUN/run:), ftplib.FTP/telnetlib/Net::FTP/TFTP clients,
raw UDP socket protocols with no hmac/crc/digest call in the same
module Checked here: dockerfile, bash, python, yaml.

## Reported

```
RUN wget http://example.org/tool.tar.gz && tar xzf tool.tar.gz
```

## Not reported

```
RUN wget https://example.org/tool.tar.gz && echo "abc123  tool.tar.gz" | sha256sum -c && tar xzf tool.tar.gz
```

## Suppress it

Put `rcanary: ignore RC6018` in a comment on the line, or on the line above.

