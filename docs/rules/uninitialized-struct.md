# RC5069: Missing Initialization of a Variable

- **Rule:** `RC5069`
- **Slug:** `uninitialized-struct`
- **CWE:** CWE-456
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Critical variables not initialised: C/C++ struct/array locals (struct
sockaddr_*, struct sigaction, struct addrinfo hints, password/key
buffers) declared without initializer and used (passed to
bind/connect/sigaction/getaddrinfo/send/write) with no memset/=
{0}/bzero first; malloc()'d struct returned or written out without
memset/calloc; C++ class members of scalar/pointer type not
initialised in any constructor (cppcheck uninitMemberVar); Java/C#
security-flag fields relying on default false/null Checked here: c,
cpp.

## Reported

```
struct addrinfo hints; hints.ai_family = AF_UNSPEC; getaddrinfo(h, p, &hints, &res);
```

## Not reported

```
struct addrinfo hints = {0}; hints.ai_family = AF_UNSPEC; getaddrinfo(h, p, &hints, &res);
```

## Suppress it

Put `rkanary: ignore RC5069` in a comment on the line, or on the line above.

