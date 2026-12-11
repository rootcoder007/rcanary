# RC7010: Direct Use of Unsafe JNI

- **Rule:** `RC7010`
- **Slug:** `jni-unchecked`
- **CWE:** CWE-111
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Java 'native' method declarations whose parameters include
String/byte[]/arrays, paired with JNI C sources using
GetStringUTFChars/GetByteArrayElements/GetPrimitiveArrayCritical
without a NULL check or without the matching Release* call Checked
here: c, cpp.

## Reported

```
const char *s = (*env)->GetStringUTFChars(env, js, NULL); strcpy(buf, s);
```

## Not reported

```
const char *s = (*env)->GetStringUTFChars(env, js, NULL); if (s == NULL) return; snprintf(buf, sizeof buf, "%s", s); (*env)->ReleaseStringUTFChars(env, js, s);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7010` in a comment on the line, or on the line above.

