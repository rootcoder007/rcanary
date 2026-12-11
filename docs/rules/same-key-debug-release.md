# RC8031: Public Key Re-Use for Signing both Debug and Production Code

- **Rule:** `RC8031`
- **Slug:** `same-key-debug-release`
- **CWE:** CWE-1291
- **Severity:** warning
- **Precision:** medium
- **Languages:** groovy

## What it reports

Same signing key referenced for debug and production: Gradle
signingConfigs debug/release with same storeFile, CI workflows signing
debug and release artifacts with the same secret/key path,
firmware/RTL with identical pubkey-hash constants for debug and prod.
Checked here: groovy.

## Reported

```
release { storeFile file('k.jks') } debug { storeFile file('k.jks') }
```

## Not reported

```
release { storeFile file('release.jks') } debug { storeFile file('debug.jks') }
```

## Suppress it

Put `rkanary: ignore RC8031` in a comment on the line, or on the line above.

