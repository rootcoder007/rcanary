# RC5091: Authentication Bypass: OpenSSL CTX Object Modified after SSL Objects are Created

- **Rule:** `RC5091`
- **Slug:** `ssl-ctx-after-ssl-new`
- **CWE:** CWE-593
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

In one function (or one file, by order), SSL_CTX_set_* / SSL_CTX_use_*
/ SSL_CTX_load_verify_locations calls on ctx after SSL_new(ctx).
Checked here: c, cpp.

## Reported

```
ssl = SSL_new(ctx); SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
```

## Not reported

```
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL); ssl = SSL_new(ctx);
```

## Suppress it

Put `rkanary: ignore RC5091` in a comment on the line, or on the line above.

