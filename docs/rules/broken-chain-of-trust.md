# RC5037: Improper Following of a Certificate's Chain of Trust

- **Rule:** `RC5037`
- **Slug:** `broken-chain-of-trust`
- **CWE:** CWE-296
- **Severity:** error
- **Precision:** high
- **Languages:** java, javascript, typescript, python, go

## What it reports

Custom trust anchors / chain shortcuts: ssl.create_default_context with
load_verify_locations of a bundled self-signed cert plus
check_hostname False; Java TrustManager whose checkServerTrusted body
is empty; Node rejectUnauthorized:false; Go InsecureSkipVerify:true;
X509_STORE_CTX verify callback returning 1 unconditionally; R curl
handle cainfo pointing to inst/ file. Checked here: java, javascript,
typescript, python, go.

## Reported

```
public void checkServerTrusted(X509Certificate[] c, String a) {}
```

## Not reported

```
use the default TrustManagerFactory
```

## Suppress it

Put `rkanary: ignore RC5037` in a comment on the line, or on the line above.

