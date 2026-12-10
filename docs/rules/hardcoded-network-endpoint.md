# RC4214: Initialization with Hard-Coded Network Resource Configuration Data

- **Rule:** `RC4214`
- **Slug:** `hardcoded-network-endpoint`
- **CWE:** CWE-1051
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, c, cpp

## What it reports

string literal matching IPv4/IPv6/hostname/URL passed to network calls
(url(), socketConnection(host=), httr::GET, curl::curl, download.file,
connect/inet_addr/getaddrinfo, requests.get) or assigned to
host/endpoint/server names; exclude localhost, example.com, docs/tests
Checked here: r, python, c, cpp.

## Reported

```
con <- socketConnection(host = "10.0.3.17", port = 5432)
```

## Not reported

```
con <- socketConnection(host = Sys.getenv("DB_HOST"), port = 5432)
```

## Suppress it

Put `rcanary: ignore RC4214` in a comment on the line, or on the line above.

