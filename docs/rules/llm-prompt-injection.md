# RC4256: Improper Neutralization of Input Used for LLM Prompting

- **Rule:** `RC4256`
- **Slug:** `llm-prompt-injection`
- **CWE:** CWE-1427
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Taint: untrusted input (request data, file contents, commandArgs, web
pages) concatenated into the system prompt or instruction text of an
LLM call (paste0/glue into chat()/system_prompt/messages content)
rather than passed as a separately delimited user message. Checked
here: r, python.

## Reported

```
chat(system_prompt = paste("Summarise:", req$body$text))
```

## Not reported

```
chat(system_prompt = "Summarise the user's text.", req$body$text)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4256` in a comment on the line, or on the line above.

