# RC5160: Insufficient Encapsulation of Machine-Dependent Functionality

- **Rule:** `RC5160`
- **Slug:** `unencapsulated-machine-code`
- **CWE:** CWE-1105
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

inline asm, CPU intrinsics (immintrin.h, __builtin_ia32_*, arm_neon.h),
endianness or word-size macros used outside a dedicated platform file;
R: Sys.info()/R.version$arch branches inside algorithm code Checked
here: c, cpp.

## Reported

```
double sum(const double *x) { __m256d v = _mm256_loadu_pd(x); return v[0]; }
```

## Not reported

```
#ifdef __AVX__
double sum(const double *x) { __m256d v = _mm256_loadu_pd(x); return v[0]; }
#endif
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5160` in a comment on the line, or on the line above.

