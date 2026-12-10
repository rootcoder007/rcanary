# RC5092: Use of Wrong Operator in String Comparison

- **Rule:** `RC5092`
- **Slug:** `string-literal-pointer-compare`
- **CWE:** CWE-597
- **Severity:** error
- **Precision:** medium
- **Languages:** c, java, python

## What it reports

C/C++: == or != where one operand is a string literal and the other is
not a std::string-declared variable (char*, CHAR(x),
CHAR(STRING_ELT(...)), argv[i]); Java: == / != with a String literal
or two String-typed operands; Python: `is` with a str literal. Checked
here: c, java, python.

## Reported

```
if (CHAR(STRING_ELT(x, 0)) == "yes") n++;
```

## Not reported

```
if (strcmp(CHAR(STRING_ELT(x, 0)), "yes") == 0) n++;
```

## Suppress it

Put `rcanary: ignore RC5092` in a comment on the line, or on the line above.

