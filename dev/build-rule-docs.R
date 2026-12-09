# SPDX-License-Identifier: LicenseRef-Proprietary

source("R/rules.R")
rules <- rcanary_rules()
dir.create("docs/rules", recursive = TRUE, showWarnings = FALSE)
for (i in seq_len(nrow(rules))) {
  rule <- rules[i, ]
  lines <- c(
    paste0("# ", rule$id, ": ", rule$title),
    "",
    paste0("- **Rule:** `", rule$id, "`"),
    paste0("- **Slug:** `", rule$slug, "`"),
    paste0("- **CWE:** ", rule$cwe),
    paste0("- **Severity:** ", rule$level),
    paste0("- **Precision:** ", rule$precision),
    "",
    "## What it reports",
    "",
    rule$description,
    "",
    "## Suppress it",
    "",
    "```r",
    paste0("# rcanary: ignore ", rule$id),
    "...",
    "```",
    "",
    "```r",
    "... # rcanary: ignore",
    "```",
    "",
    "Prefer a sanitizer or a validation call over a suppression.",
    ""
  )
  writeLines(lines, file.path("docs/rules", paste0(rule$slug, ".md")))
}
