# RC4255: Improper Validation of Generative AI Output

- **Rule:** `RC4255`
- **Slug:** `llm-output-to-sink`
- **CWE:** CWE-1426
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Taint source = generative-AI responses (ellmer chat$chat(),
openai/anthropic SDK calls, httr2 requests to LLM endpoints) flowing
to eval/parse/system/DBI/file paths/HTML render sinks without
validation. Checked here: r, python, javascript, typescript.

## Reported

```
eval(parse(text = chat$chat(q)))
```

## Not reported

```
ans <- chat$chat(q); stopifnot(ans %in% c("yes", "no"))
```

## Suppress it

Put `rcanary: ignore RC4255` in a comment on the line, or on the line above.

