# RC5042: Key Exchange without Entity Authentication

- **Rule:** `RC5042`
- **Slug:** `unauthenticated-key-exchange`
- **CWE:** CWE-322
- **Severity:** warning
- **Precision:** low
- **Languages:** python, c, cpp, javascript, typescript

## What it reports

Unauthenticated key agreement: DH/ECDH/X25519 shared-secret derivation
(DH_compute_key, EVP_PKEY_derive, X25519, crypto.diffieHellman,
KeyAgreement.doSecret, sodium crypto_kx/crypto_scalarmult) on a peer
public key received from the network with no signature/MAC verify call
on that key in the function or protocol module. Checked here: python,
c, cpp, javascript, typescript.

## Reported

```
s = priv.exchange(X25519PublicKey.from_public_bytes(sock.recv(32)))
```

## Not reported

```
verify(sig, peer_pub, peer_identity_key); s = priv.exchange(peer_pub)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5042` in a comment on the line, or on the line above.

