# RC8049: Use of a Broken or Risky Cryptographic Algorithm

- **Rule:** `RC8049`
- **Slug:** `broken-crypto-algorithm`
- **CWE:** CWE-327
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, java, c, cpp, javascript, typescript, go, verilog

## What it reports

Aggregate: RC1007 weak-hash (R digest/openssl md5/sha1) plus C/C++
MD5_*/SHA1_*/DES_*/RC4/EVP_md5/EVP_des_*; Python hashlib.md5/sha1,
Crypto.Cipher.DES/ARC4; Java
MessageDigest/Cipher.getInstance("MD5"|"SHA1"|"DES"|"RC4"|"/ECB/");
HDL: module/instance names matching (?i)des|3des|rc4|md5|sha1 in RTL.
Checked here: python, java, c, cpp, javascript, typescript, go,
verilog.

## Reported

```
h = hashlib.md5(data).hexdigest()
```

## Not reported

```
h = hashlib.sha256(data).hexdigest()
```

## Suppress it

Put `rcanary: ignore RC8049` in a comment on the line, or on the line above.

