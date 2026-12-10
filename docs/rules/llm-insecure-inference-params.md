# RC4257: Insecure Setting of Generative AI/ML Model Inference Parameters

- **Rule:** `RC4257`
- **Slug:** `llm-insecure-inference-params`
- **CWE:** CWE-1434
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

LLM call arguments with risky literal inference parameters: temperature
> 1.5, top_p > 1, no max_tokens/max_output_tokens on calls whose
output feeds a sink, safety settings set to BLOCK_NONE. Checked here:
r, python.

## Reported

```
chat_openai(params = params(temperature = 2))
```

## Not reported

```
chat_openai(params = params(temperature = 0.2))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4257` in a comment on the line, or on the line above.

