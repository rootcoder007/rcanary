# RC7510: Class with Excessively Deep Inheritance

- **Rule:** `RC7510`
- **Slug:** `deep-inheritance`
- **CWE:** CWE-1074
- **Severity:** note
- **Precision:** high
- **Languages:** repo

## What it reports

inheritance depth > 5 computed from class declarations (C++ bases, Java
extends, Python bases, R setClass contains=, R6Class inherit=) Checked
here: repo.

## Reported

```
==> A.java <==
class B extends A {}
class C extends B {}
class D extends C {}
class E extends D {}
class F extends E {}
class G extends F {}
```

## Not reported

```
==> A.java <==
class B extends A {}
class C extends B {}
```

## Suppress it

Put `rcanary: ignore RC7510` in a comment on the line, or on the line above.

