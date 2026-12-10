# RC7020: Unprotected Alternate Channel

- **Rule:** `RC7020`
- **Slug:** `unprotected-alternate-channel`
- **CWE:** CWE-420
- **Severity:** warning
- **Precision:** medium
- **Languages:** dockerfile, bash, yaml, properties, json, python

## What it reports

Alternate channel weaker than the primary: debug/inspection ports
exposed (JDWP -agentlib:jdwp=...address=*:port or 0.0.0.0, node
--inspect=0.0.0.0, Python debugpy.listen(("0.0.0.0", ...)), R
httpuv/servr on 0.0.0.0 alongside a TLS proxy); plaintext listener
serving the same app as a TLS server block (nginx listen 80 without
return 301 https; Spring server.http.port in addition to ssl);
management port without TLS (management.server.ssl.enabled=false)
Checked here: dockerfile, bash, yaml, properties, json, python.

## Reported

```
ENTRYPOINT ["java","-agentlib:jdwp=transport=dt_socket,server=y,address=*:5005","-jar","app.jar"]
```

## Not reported

```
ENTRYPOINT ["java","-jar","app.jar"]
```

## Suppress it

Put `rcanary: ignore RC7020` in a comment on the line, or on the line above.

