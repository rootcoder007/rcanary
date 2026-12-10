# Usage: Rscript dev/tools/check-rules.R [family-regex]
# Regenerates nothing; reads inst/rules from the working tree through the
# rcanary.rules_dir option and runs every bad/good example of the matching
# families against the installed package. Prints only failures.
args <- commandArgs(TRUE)
fam <- if (length(args)) args[[1L]] else "."
suppressMessages(library(rcanary))
options(rcanary.rules_dir = normalizePath("inst/rules"))
db <- rcanary:::rc_rule_db()
recs <- Filter(function(r) grepl(fam, r$Family), db$records)
run <- function(rec, which) {
  code <- rcanary:::rc_dcf_text(rec[[which]])
  file <- rec[["Test-File"]]
  if (grepl("\\.(php|phtml)$", file) && !grepl("<\\?php", code)) code <- paste0("<?php\n", code)
  dir <- tempfile("rule"); path <- file.path(dir, file)
  dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
  writeLines(code, path, useBytes = TRUE)
  r <- rcanary_scan(dir, include = rec$Id, quiet = TRUE)
  unlink(dir, recursive = TRUE)
  r
}
nf <- 0L
for (rec in recs) {
  t0 <- proc.time()[[3]]
  b <- tryCatch(run(rec, "Bad"), error = function(e) e)
  if (inherits(b, "error")) { cat("ERROR", rec$Id, rec$Slug, conditionMessage(b), "\n"); nf <- nf + 1L; next }
  if (nrow(b$errors)) cat("PARSEERR", rec$Id, rec$Slug, b$errors$message[1], "\n")
  if (!rec$Id %in% b$findings$rule) { cat("MISS", rec$Id, rec$Slug, "|", gsub("\n", " / ", rcanary:::rc_dcf_text(rec$Bad)), "\n"); nf <- nf + 1L }
  if (!is.null(rec$Good) && !is.na(rec$Good)) {
    g <- run(rec, "Good")
    if (rec$Id %in% g$findings$rule) { cat("FP  ", rec$Id, rec$Slug, "|", gsub("\n", " / ", rcanary:::rc_dcf_text(rec$Good)), "\n"); nf <- nf + 1L }
  }
  dt <- proc.time()[[3]] - t0
  if (dt > 2) cat("SLOW", rec$Id, rec$Slug, round(dt, 1), "s\n")
}
cat(length(recs), "rules,", nf, "failing\n")
