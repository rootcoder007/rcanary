# RC6810: Critical Data Element Declared Public

- **Rule:** `RC6810`
- **Slug:** `public-sensitive-field`
- **CWE:** CWE-766
- **Severity:** warning
- **Precision:** medium
- **Languages:** cpp, csharp, java, r

## What it reports

public data members/fields named
password|secret|key|token|pin|balance|isAdmin|privilege in C++/Java/C#
classes; C structs in installed headers (inst/include) exposing key
material fields; R6 public list entries with those names; NAMESPACE
export() of a non-function object holding credentials or config
Checked here: cpp, csharp, java, r.

## Reported

```
class Session { public: std::string token; };
```

## Not reported

```
class Session { private: std::string token; };
```

## Suppress it

Put `rkanary: ignore RC6810` in a comment on the line, or on the line above.

