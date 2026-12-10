# RC5152: Invokable Control Element with Variadic Parameters

- **Rule:** `RC5152`
- **Slug:** `variadic-function`
- **CWE:** CWE-1056
- **Severity:** note
- **Precision:** high
- **Languages:** c, cpp, java, csharp

## What it reports

function definitions with variadic parameters (C/C++ `...`/va_list,
Java `T...`, C# params) excluding printf-style functions carrying
__attribute__((format)); R `...` is idiomatic and not reported Checked
here: c, cpp, java, csharp.

## Reported

```
int sum(int n, ...) { va_list ap; va_start(ap, n); va_end(ap); return 0; }
```

## Not reported

```
int sum(int n, const int *xs) { return 0; }
```

## Suppress it

Put `rcanary: ignore RC5152` in a comment on the line, or on the line above.

