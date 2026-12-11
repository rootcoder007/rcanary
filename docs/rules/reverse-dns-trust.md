# RC5049: Reliance on Reverse DNS Resolution for a Security-Critical Action

- **Rule:** `RC5049`
- **Slug:** `reverse-dns-trust`
- **CWE:** CWE-350
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, python, c, cpp, go

## What it reports

Reverse lookup result reaching a string comparison/security decision: C
gethostbyaddr()/getnameinfo() without NI_NUMERICHOST ->
strcmp/strcasecmp/strstr/strncmp; Java
InetAddress.getHostName()/getCanonicalHostName() ->
equals/endsWith/matches; Python socket.gethostbyaddr()/getfqdn() ->
==/endswith/in; Go net.LookupAddr() -> ==/strings.HasSuffix Checked
here: java, python, c, cpp, go.

## Reported

```
if (addr.getCanonicalHostName().endsWith(".corp.example")) grant();
```

## Not reported

```
Resolve the name forward (getaddrinfo/LookupHost) and require the peer IP to be in the result, or authenticate with TLS client certs
```

## Suppress it

Put `rkanary: ignore RC5049` in a comment on the line, or on the line above.

