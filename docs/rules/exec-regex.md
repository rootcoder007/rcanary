# RC6825: Executable Regular Expression Error

- **Rule:** `RC6825`
- **Slug:** `exec-regex`
- **CWE:** CWE-624
- **Severity:** error
- **Precision:** high
- **Languages:** php, perl

## What it reports

PHP preg_replace() whose pattern literal ends with an e modifier
(/.../e) or whose pattern is non-literal; Perl s///e or s///ee, regex
with (?{ }) / (??{ }) or `use re 'eval'` on interpolated input.
Checked here: php, perl.

## Reported

```
preg_replace("/(.*)/e", "strtoupper('\1')", $in);
```

## Not reported

```
preg_replace_callback("/(.*)/", fn($m) => strtoupper($m[1]), $in);
```

## Suppress it

Put `rkanary: ignore RC6825` in a comment on the line, or on the line above.

