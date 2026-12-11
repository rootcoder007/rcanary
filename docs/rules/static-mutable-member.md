# RC6811: Static Member Data Element outside of a Singleton Class Element

- **Rule:** `RC6811`
- **Slug:** `static-mutable-member`
- **CWE:** CWE-1042
- **Severity:** note
- **Precision:** medium
- **Languages:** cpp, java, csharp

## What it reports

non-const/non-final static data member in a class that is not a
singleton (no private constructor + single accessor) Checked here:
cpp, java, csharp.

## Reported

```
class Cfg { public: static int level; };
```

## Not reported

```
class Cfg { public: static const int level = 1; };
```

## Suppress it

Put `rkanary: ignore RC6811` in a comment on the line, or on the line above.

