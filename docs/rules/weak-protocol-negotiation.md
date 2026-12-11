# RC4170: Selection of Less-Secure Algorithm During Negotiation

- **Rule:** `RC4170`
- **Slug:** `weak-protocol-negotiation`
- **CWE:** CWE-757
- **Severity:** warning
- **Precision:** high
- **Languages:** nginx, apache, r, c, cpp, python, javascript, typescript

## What it reports

weak protocol or algorithm offered in negotiation: curl/httr sslversion
set to TLSv1.0/1.1 or SSLv3 (CURL_SSLVERSION_TLSv1_0/1), SSL_CTX
without SSL_CTX_set_min_proto_version >= TLS1_2 or with SSLv23_method
+ no options, cipher lists containing
RC4/DES/3DES/NULL/EXPORT/aNULL/MD5; nginx ssl_protocols TLSv1/TLSv1.1,
Apache SSLProtocol all; sshd Ciphers *-cbc, KexAlgorithms
diffie-hellman-group1-sha1; JWT verify accepting alg "none" or
algorithm list from the token header Checked here: nginx, apache, r,
c, cpp, python, javascript, typescript.

## Reported

```
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
```

## Not reported

```
ssl_protocols TLSv1.2 TLSv1.3;
```

## Suppress it

Put `rkanary: ignore RC4170` in a comment on the line, or on the line above.

