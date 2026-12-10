# RC4091: Unintended Proxy or Intermediary

- **Rule:** `RC4091`
- **Slug:** `unintended-proxy`
- **CWE:** CWE-441
- **Severity:** error
- **Precision:** medium
- **Languages:** nginx, apache

## What it reports

Aggregate: RC1015 ssrf (CWE-918) plus open-proxy configs: Apache
ProxyRequests On without Require restrictions; nginx proxy_pass using
$arg_*/$http_*/$request_uri-derived host or resolver with variables
from request; Squid http_access allow all; Node http-proxy target from
req.query/req.headers Checked here: nginx, apache.

## Reported

```
location /p { proxy_pass http://$arg_host; }
```

## Not reported

```
location /p { proxy_pass http://backend; }
```

## Suppress it

Put `rcanary: ignore RC4091` in a comment on the line, or on the line above.

