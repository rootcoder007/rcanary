# RC6819: Data Element containing Pointer Item without Proper Copy Control Element

- **Rule:** `RC6819`
- **Slug:** `pointer-member-no-copy-control`
- **CWE:** CWE-1098
- **Severity:** warning
- **Precision:** high
- **Languages:** cpp

## What it reports

class with a raw pointer data member that owns memory (deleted in
destructor) but no user-declared or deleted copy constructor and copy
assignment (rule of three) Checked here: cpp.

## Reported

```
class Buf { char *p; public: ~Buf() { delete[] p; } };
```

## Not reported

```
class Buf { char *p; public: Buf(const Buf &) = delete; Buf &operator=(const Buf &) = delete; ~Buf() { delete[] p; } };
```

## Suppress it

Put `rkanary: ignore RC6819` in a comment on the line, or on the line above.

