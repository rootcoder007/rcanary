# RC4017: Improper Neutralization of Escape, Meta, or Control Sequences

- **Rule:** `RC4017`
- **Slug:** `control-sequence-injection`
- **CWE:** CWE-150
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

Taint: request data, file contents read with readLines()/read_file(),
or LLM response text -> terminal writers
cat()/message()/print()/cli::cli_text(); Python
print/sys.stdout.write; JS console.log; without
cli::ansi_strip()/gsub("[[:cntrl:]]") neutralisation. AI/ML: untrusted
text concatenated into an LLM prompt (ellmer chat$chat(paste(...)),
openai messages content f-string) flagged as prompt-injection note
Checked here: r.

## Reported

```
cat(readLines(url(input$u)), sep = "\n")
```

## Not reported

```
cat(cli::ansi_strip(readLines(url(input$u))), sep = "\n")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4017` in a comment on the line, or on the line above.

