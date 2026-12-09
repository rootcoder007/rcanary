# SPDX-License-Identifier: LicenseRef-Proprietary

# Benchmark the scanner on a directory.
# usage: Rscript bench/bench.R <path> [reps]

library(rcanary)

args <- commandArgs(trailingOnly = TRUE)
path <- if (length(args) >= 1L) args[[1L]] else "."
reps <- if (length(args) >= 2L) as.integer(args[[2L]]) else 3L

files <- list.files(
  path, recursive = TRUE, full.names = TRUE,
  pattern = "\\.(R|r|Rmd|rmd|qmd|Qmd|Rnw|rnw)$"
)
lines <- sum(vapply(files, function(f) {
  length(readLines(f, warn = FALSE, encoding = "UTF-8"))
}, integer(1)))

times <- numeric(reps)
result <- NULL
for (i in seq_len(reps)) {
  elapsed <- system.time(result <- rcanary_scan(path, quiet = TRUE))
  times[[i]] <- elapsed[["elapsed"]]
}
best <- min(times)

cat(sprintf(
  paste0(
    "path=%s files=%d lines=%d findings=%d reps=%d ",
    "best=%.3fs files_per_s=%.1f lines_per_s=%.0f\n"
  ),
  path, length(files), lines, nrow(result$findings), reps,
  best, length(files) / best, lines / best
))
