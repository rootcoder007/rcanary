# SPDX-License-Identifier: LicenseRef-Proprietary

#' Parse R source into a positioned syntax tree
#'
#' Wraps \code{\link[base]{parse}} and \code{\link[utils]{getParseData}} into a tree the
#' analyser can walk. Every node keeps its source position, so a finding
#' always points at the line and column that produced it.
#'
#' @param text A character vector of source lines, or one string.
#' @param file File name recorded on the tree and used in reports.
#' @return A `rcanary_ast` object.
#' @examples
#' ast <- rcanary_parse("f <- function(x) system(x)", file = "demo.R")
#' ast$file
#' @export
rcanary_parse <- function(text, file = "<text>") {
  if (length(text) > 1L) {
    text <- paste(text, collapse = "\n")
  }
  expr <- parse(text = text, keep.source = TRUE)
  pd <- utils::getParseData(expr)

  if (is.null(pd) || !nrow(pd)) {
    pd <- data.frame(
      id = integer(), parent = integer(), token = character(),
      text = character(), terminal = logical(),
      line1 = integer(), col1 = integer(), line2 = integer(), col2 = integer(),
      stringsAsFactors = FALSE
    )
  }

  comments <- pd[pd$token == "COMMENT", c("line1", "col1", "text"), drop = FALSE]
  names(comments) <- c("line", "col", "text")
  comments <- comments[order(comments$line, comments$col), , drop = FALSE]
  pd <- pd[pd$token != "COMMENT", , drop = FALSE]
  pd <- pd[order(pd$id), , drop = FALSE]

  key <- as.character(pd$id)
  # Sibling order is source order; `getParseData()` rows are ordered by id,
  # which puts an operator before its operands.
  ord <- order(pd$line1, pd$col1, pd$id)
  ast <- list(
    file = file,
    lines = strsplit(text, "\n", fixed = TRUE)[[1L]],
    pd = pd,
    token = structure(pd$token, names = key),
    text = structure(pd$text, names = key),
    parent = structure(pd$parent, names = key),
    line1 = structure(pd$line1, names = key),
    col1 = structure(pd$col1, names = key),
    line2 = structure(pd$line2, names = key),
    col2 = structure(pd$col2, names = key),
    kids = split(pd$id[ord], as.character(pd$parent[ord])),
    comments = comments
  )
  # The accessors below index these by node id. The named vectors above
  # stay as they were, but a lookup by name scans every name, which made a
  # scan quadratic in the size of a file (rlang: 13 minutes).
  n <- if (nrow(pd)) max(pd$id) else 0L
  at <- integer(n)
  at[pd$id] <- seq_len(nrow(pd))
  at[at == 0L] <- NA_integer_
  kidl <- vector("list", n)
  kl <- split(pd$id[ord], pd$parent[ord])
  pid <- as.integer(names(kl))
  ok <- pid >= 1L & pid <= n
  kidl[pid[ok]] <- kl[ok]
  ast$at <- at
  ast$kidl <- kidl
  ast$v <- list(
    token = pd$token, text = pd$text, parent = pd$parent,
    line1 = pd$line1, col1 = pd$col1, line2 = pd$line2, col2 = pd$col2
  )
  ast$roots <- pd$id[pd$parent == 0L]
  ast$roots <- ast$roots[order(
    ast$line1[as.character(ast$roots)],
    ast$col1[as.character(ast$roots)]
  )]
  class(ast) <- "rcanary_ast"
  ast
}

#' @export
print.rcanary_ast <- function(x, ...) {
  cat("<rcanary_ast>", x$file, "-", length(x$roots), "top-level expressions\n")
  invisible(x)
}

rc_kids <- function(ast, id) {
  out <- if (length(id) == 1L && !is.na(id) && id >= 1L && id <= length(ast$kidl)) ast$kidl[[id]]
  if (is.null(out)) integer() else out
}

# The row of each id, NA for one the file does not have (as the lookup by
# name gave)
rc_at <- function(ast, id) {
  i <- rep(NA_integer_, length(id))
  ok <- !is.na(id) & id >= 1L & id <= length(ast$at)
  i[ok] <- ast$at[id[ok]]
  i
}

rc_tok <- function(ast, id) {
  ast$v$token[rc_at(ast, id)]
}

rc_txt <- function(ast, id) {
  ast$v$text[rc_at(ast, id)]
}

rc_parent <- function(ast, id) {
  ast$v$parent[rc_at(ast, id)]
}

rc_line <- function(ast, id) {
  ast$v$line1[rc_at(ast, id)]
}

rc_col <- function(ast, id) {
  ast$v$col1[rc_at(ast, id)]
}

rc_end_line <- function(ast, id) {
  ast$v$line2[rc_at(ast, id)]
}

rc_end_col <- function(ast, id) {
  ast$v$col2[rc_at(ast, id)]
}

rc_is_function <- function(ast, id) {
  kids <- rc_kids(ast, id)
  if (!length(kids)) {
    return(FALSE)
  }
  first <- kids[[1L]]
  identical(rc_tok(ast, first), "FUNCTION") || identical(rc_txt(ast, first), "\\")
}

rc_is_call <- function(ast, id) {
  kids <- rc_kids(ast, id)
  if (length(kids) < 2L || !identical(rc_tok(ast, kids[[1L]]), "expr")) {
    return(FALSE)
  }
  toks <- rc_tok(ast, kids)
  any(toks == "'('") && any(toks == "')'")
}

# The callee is the first child of a call node: a symbol, a namespace
# reference, or a `$` method.
rc_callee <- function(ast, call_id) {
  kids <- rc_kids(ast, call_id)
  if (!length(kids)) {
    return(NULL)
  }
  callee <- kids[[1L]]
  if (!identical(rc_tok(ast, callee), "expr")) {
    return(NULL)
  }
  inner <- rc_kids(ast, callee)
  inner_toks <- rc_tok(ast, inner)
  pkg <- NA_character_
  if ("NS_GET" %in% inner_toks) {
    hit <- inner[inner_toks == "SYMBOL_PACKAGE"]
    if (length(hit)) {
      pkg <- rc_txt(ast, hit[[1L]])
    }
  }
  fns <- inner[inner_toks == "SYMBOL_FUNCTION_CALL"]
  if (length(fns)) {
    return(list(
      name = rc_txt(ast, fns[[1L]]),
      pkg = pkg,
      method = "'$'" %in% inner_toks,
      callee = callee
    ))
  }
  syms <- inner[inner_toks == "SYMBOL"]
  if (length(syms) == 1L && length(inner) == 1L) {
    return(list(name = rc_txt(ast, syms), pkg = NA_character_,
                method = FALSE, callee = callee))
  }
  NULL
}

# Arguments of a call, in source order, with names when supplied.
rc_args <- function(ast, call_id) {
  kids <- rc_kids(ast, call_id)
  toks <- rc_tok(ast, kids)
  lp <- which(toks == "'('")
  rp <- which(toks == "')'")
  if (!length(lp) || !length(rp)) {
    return(list())
  }
  lp <- lp[[1L]]
  rp <- rp[[length(rp)]]
  if (rp <= lp + 1L) {
    return(list())
  }
  inner <- kids[seq.int(lp + 1L, rp - 1L)]
  out <- list()
  name <- ""
  pos <- 0L
  for (kid in inner) {
    tok <- rc_tok(ast, kid)
    if (tok == "','") {
      next
    }
    if (tok == "SYMBOL_SUB") {
      name <- rc_txt(ast, kid)
      next
    }
    if (tok == "EQ_SUB") {
      next
    }
    pos <- pos + 1L
    out[[pos]] <- list(id = kid, name = name, pos = pos)
    name <- ""
  }
  out
}

rc_arg <- function(args, pos = NULL, name = NULL) {
  if (!is.null(name)) {
    for (arg in args) {
      if (identical(arg$name, name)) {
        return(arg$id)
      }
    }
    return(NULL)
  }
  if (pos <= length(args)) args[[pos]]$id else NULL
}

# Root symbol of an assignment target: `x`, `x$y` and `names(x)` all
# bind `x` for this analysis.
rc_target <- function(ast, id) {
  if (identical(rc_tok(ast, id), "SYMBOL")) {
    return(rc_txt(ast, id))
  }
  kids <- rc_kids(ast, id)
  if (!length(kids)) {
    return(NA_character_)
  }
  # Replacement form: names(x) <- v binds x, not names().
  if (rc_is_call(ast, id)) {
    args <- rc_args(ast, id)
    if (length(args)) {
      return(rc_target(ast, args[[1L]]$id))
    }
    return(NA_character_)
  }
  # x$y, x[[i]] and x@y bind the object, which is the leftmost child.
  for (kid in kids) {
    tok <- rc_tok(ast, kid)
    if (tok == "expr") {
      return(rc_target(ast, kid))
    }
    if (tok == "SYMBOL") {
      return(rc_txt(ast, kid))
    }
  }
  NA_character_
}

# Literal string value of a node, or NA when it is not a literal.
rc_string <- function(ast, id) {
  if (is.null(id)) {
    return(NA_character_)
  }
  if (identical(rc_tok(ast, id), "STR_CONST")) {
    value <- parse(text = rc_txt(ast, id))[[1L]]
    return(as.character(value))
  }
  kids <- rc_kids(ast, id)
  if (length(kids) == 1L && identical(rc_tok(ast, kids[[1L]]), "STR_CONST")) {
    return(rc_string(ast, kids[[1L]]))
  }
  NA_character_
}
