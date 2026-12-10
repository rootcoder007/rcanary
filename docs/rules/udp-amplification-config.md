# RC7018: Insufficient Control of Network Message Volume (Network Amplification)

- **Rule:** `RC7018`
- **Slug:** `udp-amplification-config`
- **CWE:** CWE-406
- **Severity:** warning
- **Precision:** medium
- **Languages:** bash, dockerfile, yaml, text, ini, nginx

## What it reports

UDP amplification-prone service config: memcached started with -U
<port> != 0 or UDP enabled; BIND recursion yes with allow-recursion
any/absent ACL; dnsmasq/Unbound access-control 0.0.0.0/0 allow; ntpd
without 'restrict default noquery' / monlist enabled; chrony 'allow'
with no subnet; Dockerfile/compose EXPOSE or ports of 11211/udp,
53/udp, 123/udp, 1900/udp on 0.0.0.0 Checked here: bash, dockerfile,
yaml, text, ini, nginx.

## Reported

```
memcached -U 11211 -l 0.0.0.0
```

## Not reported

```
memcached -U 0 -l 127.0.0.1
```

## Suppress it

Put `rcanary: ignore RC7018` in a comment on the line, or on the line above.

