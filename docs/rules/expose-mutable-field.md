# RC6406: Returning a Mutable Object to an Untrusted Caller

- **Rule:** `RC6406`
- **Slug:** `expose-mutable-field`
- **CWE:** CWE-375
- **Severity:** note
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

Mutable internal state returned to callers: getter returns an
array/Date/mutable collection field directly (EI_EXPOSE_REP); C++
public method returns non-const reference/pointer to a private member;
R exported function returns a package-internal environment (e.g. the
cache env created with new.env() at top level) or R6 private field env
Checked here: java, csharp.

## Reported

```
public byte[] getKey() { return key; }
```

## Not reported

```
public byte[] getKey() { return key.clone(); }
```

## Suppress it

Put `rkanary: ignore RC6406` in a comment on the line, or on the line above.

