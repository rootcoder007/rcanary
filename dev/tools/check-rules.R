# Usage: Rscript dev/tools/check-rules.R [family-regex]
# Regenerates nothing; reads inst/rules from the working tree through the
# rkanary.rules_dir option and runs every bad/good example of the matching
# families against the installed package. Prints only failures.
args <- commandArgs(TRUE)
fam <- if (length(args)) args[[1L]] else "."
suppressMessages(library(rkanary))
options(rkanary.rules_dir = normalizePath("inst/rules"))
db <- rkanary:::rc_rule_db()
recs <- Filter(function(r) grepl(fam, r$Family), db$records)
write_fixture <- function(dir, file, code) {
  lines <- strsplit(code, "\n", fixed = TRUE)[[1L]]
  marks <- grep("^==> (.+) <==$", lines)
  if (!length(marks)) {
    marks <- 0L
    lines <- c(paste0("==> ", file, " <=="), lines)
    marks <- 1L
  }
  ends <- c(marks[-1L] - 1L, length(lines))
  for (k in seq_along(marks)) {
    path <- file.path(dir, sub("^==> (.+) <==$", "\\1", lines[[marks[[k]]]]))
    body <- if (ends[[k]] > marks[[k]]) lines[(marks[[k]] + 1L):ends[[k]]] else character()
    if (grepl("\\.(php|phtml)$", path) && !any(grepl("<\\?php", body))) body <- c("<?php", body)
    dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
    writeLines(body, path, useBytes = TRUE)
  }
}
run <- function(rec, which) {
  dir <- tempfile("rule")
  write_fixture(dir, rec[["Test-File"]], rkanary:::rc_dcf_text(rec[[which]]))
  r <- rkanary_scan(dir, include = rec$Id, quiet = TRUE)
  unlink(dir, recursive = TRUE)
  r
}
nf <- 0L
for (rec in recs) {
  t0 <- proc.time()[[3]]
  b <- tryCatch(run(rec, "Bad"), error = function(e) e)
  if (inherits(b, "error")) { cat("ERROR", rec$Id, rec$Slug, conditionMessage(b), "\n"); nf <- nf + 1L; next }
  if (nrow(b$errors)) cat("PARSEERR", rec$Id, rec$Slug, b$errors$message[1], "\n")
  if (!rec$Id %in% b$findings$rule) { cat("MISS", rec$Id, rec$Slug, "|", gsub("\n", " / ", rkanary:::rc_dcf_text(rec$Bad)), "\n"); nf <- nf + 1L }
  if (!is.null(rec$Good) && !is.na(rec$Good)) {
    g <- run(rec, "Good")
    if (rec$Id %in% g$findings$rule) { cat("FP  ", rec$Id, rec$Slug, "|", gsub("\n", " / ", rkanary:::rc_dcf_text(rec$Good)), "\n"); nf <- nf + 1L }
  }
  dt <- proc.time()[[3]] - t0
  if (dt > 2) cat("SLOW", rec$Id, rec$Slug, round(dt, 1), "s\n")
}
cat(length(recs), "rules,", nf, "failing\n")
