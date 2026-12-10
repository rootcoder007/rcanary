# SPDX-License-Identifier: LicenseRef-Proprietary

#' CWE coverage
#'
#' Every weakness in MITRE's CWE research view (CWE-1000) with the rules
#' that detect it. A weakness is \code{"rule"} when at least one rule reports it
#' (directly, or for a category-level CWE through the rules of the
#' weaknesses it groups), \code{"checklist"} when it cannot be decided from code
#' and needs a person to answer the question in \code{question}, and
#' \code{"not covered"} otherwise.
#'
#' CWE is copyright The MITRE Corporation and used under the CWE Terms of
#' Use; see \code{system.file("cwe", "LICENSE", package = "rcanary")}.
#'
#' @return A data frame: \code{cwe}, \code{name}, \code{abstraction}, \code{status}, \code{rules}
#'   (comma-separated rule ids) and \code{question}.
#' @examples
#' cwe <- rcanary_cwe()
#' table(cwe$status)
#' cwe[cwe$status == "checklist", c("cwe", "question")]
#' @export
rcanary_cwe <- function() {
  if (!is.null(rc_rule_cache$cwe)) {
    return(rc_rule_cache$cwe)
  }
  tab <- utils::read.delim(system.file("cwe", "cwe.tsv", package = "rcanary"),
                           quote = "", colClasses = "character",
                           na.strings = character())
  rules <- rcanary_rules()
  direct <- list()
  for (i in seq_len(nrow(rules))) {
    for (c in strsplit(rules$cwes[[i]], ",", fixed = TRUE)[[1L]]) {
      direct[[c]] <- c(direct[[c]], rules$id[[i]])
    }
  }
  resolve <- function(cwe, depth = 0L) {
    out <- direct[[cwe]]
    row <- tab[tab$cwe == cwe, , drop = FALSE]
    if (depth > 3L || !nrow(row) || row$class != "aggregate" || !nzchar(row$refs)) {
      return(out)
    }
    for (ref in strsplit(row$refs, ",", fixed = TRUE)[[1L]]) {
      if (startsWith(ref, "CWE-")) {
        out <- c(out, resolve(ref, depth + 1L))
      } else if (ref %in% rules$id) {
        out <- c(out, ref)
      } else if (ref %in% rules$slug) {
        out <- c(out, rules$id[rules$slug == ref])
      }
    }
    out
  }
  ids <- vapply(tab$cwe, function(c) {
    paste(sort(unique(resolve(c))), collapse = ",")
  }, "", USE.NAMES = FALSE)
  status <- rep("not covered", length(ids))
  status[nzchar(ids)] <- "rule"
  status[tab$class == "checklist"] <- "checklist"
  out <- data.frame(cwe = tab$cwe, name = tab$name, abstraction = tab$abstraction,
                    status = status, rules = ids, question = tab$question,
                    stringsAsFactors = FALSE)
  rc_rule_cache$cwe <- out
  out
}

# The checklist weaknesses every scan reports as needing confirmation.
rc_checklist <- function() {
  cwe <- rcanary_cwe()
  out <- cwe[cwe$status == "checklist", c("cwe", "name", "question")]
  rownames(out) <- NULL
  out
}
