# SPDX-License-Identifier: LicenseRef-Proprietary

#' Collect the facts of an R file
#'
#' Parses one R file and flattens the parts of its syntax tree a reader cares
#' about into a table: the calls it makes, the assignments it performs, the
#' function literals it defines and the symbols it mentions. Each row keeps the
#' id of the node it came from and its source position, so a row can be read
#' next to the code that produced it.
#'
#' The \code{type} column takes one of four values:
#' \describe{
#'   \item{call}{A call expression, named after its callee.}
#'   \item{assignment}{A binding made with \code{<-}, \code{=}, \code{<<-} or
#'     \code{->}, named after the variable it binds.}
#'   \item{function}{A function literal, which has no name of its own, so
#'     \code{name} is \code{NA}.}
#'   \item{symbol}{A variable mentioned outside of a callee position, named
#'     after the variable.}
#' }
#'
#' A file that does not parse yields the empty frame rather than an error, so a
#' query over unparseable code is still safe to run.
#'
#' @param path Path to an R source file.
#' @return A \code{data.frame} with one row per node and the columns
#'   \code{node} (integer id), \code{parent} (integer id of the parent node),
#'   \code{type} (character), \code{name} (character, \code{NA} where the node
#'   has no name), \code{line} and \code{col} (integer positions) and
#'   \code{text} (the trimmed source line). The frame has zero rows when the
#'   file does not parse.
#' @examples
#' path <- tempfile(fileext = ".R")
#' writeLines("total <- sum(1, 2)", path)
#' rcanary_facts(path)
#' @export
rcanary_facts <- function(path) {
  lines <- readLines(path, warn = FALSE)
  ast <- tryCatch(rcanary_parse(lines, file = path), error = function(e) NULL)
  if (is.null(ast) || !nrow(ast$pd)) {
    return(rc_facts_frame())
  }

  pd <- ast$pd
  type <- rep(NA_character_, nrow(pd))
  name <- rep(NA_character_, nrow(pd))

  for (i in seq_len(nrow(pd))) {
    id <- pd$id[[i]]
    tok <- pd$token[[i]]
    if (tok == "SYMBOL") {
      type[[i]] <- "symbol"
      name[[i]] <- pd$text[[i]]
      next
    }
    # A binding written with `=` is an expr_or_assign_or_help node, not an
    # expr, so both token kinds are candidates here.
    if (!(tok %in% c("expr", "expr_or_assign_or_help"))) {
      next
    }
    if (rc_is_call(ast, id)) {
      info <- rc_callee(ast, id)
      type[[i]] <- "call"
      name[[i]] <- if (is.null(info)) NA_character_ else info$name
      next
    }
    if (rc_is_function(ast, id)) {
      type[[i]] <- "function"
      next
    }
    op <- rc_facts_assign_op(ast, id)
    if (!is.na(op)) {
      type[[i]] <- "assignment"
      name[[i]] <- rc_target(ast, rc_facts_target(ast, id, op))
    }
  }

  keep <- !is.na(type)
  facts <- rc_facts_frame(
    node = as.integer(pd$id[keep]),
    parent = as.integer(pd$parent[keep]),
    type = type[keep],
    name = name[keep],
    line = as.integer(pd$line1[keep]),
    col = as.integer(pd$col1[keep]),
    text = rc_facts_source(ast, pd$line1[keep])
  )
  facts <- facts[order(facts$line, facts$col, facts$node), , drop = FALSE]
  rownames(facts) <- NULL
  facts
}

#' Query the facts of an R file
#'
#' Reads one R file with \code{\link{rcanary_facts}} and keeps the rows that
#' match. Both filters are optional and both are case-sensitive, so
#' \code{name = "System"} does not match a call to \code{system}. An unknown
#' \code{type} is not an error: it matches nothing and the result has zero rows.
#'
#' @param path Path to an R source file.
#' @param type Optional character vector of node types to keep, drawn from
#'   \code{"call"}, \code{"assignment"}, \code{"function"} and \code{"symbol"}.
#' @param name Optional character vector of names to keep, matched against
#'   function and variable names exactly.
#' @return A \code{data.frame} with the columns documented in
#'   \code{\link{rcanary_facts}}, holding only the rows that match both
#'   filters. The frame has zero rows when nothing matches, when the type is
#'   unknown, or when the file does not parse.
#' @examples
#' path <- tempfile(fileext = ".R")
#' writeLines("total <- sum(1, 2)", path)
#' rcanary_query(path, type = "call")
#' rcanary_query(path, type = "assignment", name = "total")
#' @export
rcanary_query <- function(path, type = NULL, name = NULL) {
  facts <- rcanary_facts(path)
  keep <- rep(TRUE, nrow(facts))
  if (!is.null(type)) {
    keep <- keep & facts$type %in% type
  }
  if (!is.null(name)) {
    keep <- keep & facts$name %in% name
  }
  out <- facts[keep, , drop = FALSE]
  rownames(out) <- NULL
  out
}

# An empty frame with the documented shape, used when there is nothing to
# report so callers never have to special-case a missing table.
rc_facts_frame <- function(node = integer(), parent = integer(),
                           type = character(), name = character(),
                           line = integer(), col = integer(),
                           text = character()) {
  data.frame(
    node = node, parent = parent, type = type, name = name,
    line = line, col = col, text = text, stringsAsFactors = FALSE
  )
}

# The assignment operator of a node, or NA when the node is not an assignment.
rc_facts_assign_op <- function(ast, id) {
  ops <- c("LEFT_ASSIGN", "RIGHT_ASSIGN", "EQ_ASSIGN")
  toks <- rc_tok(ast, rc_kids(ast, id))
  hit <- toks[toks %in% ops]
  if (!length(hit)) {
    return(NA_character_)
  }
  hit[[1L]]
}

# The child that names the bound variable: the right operand of `->`, the left
# operand of everything else.
rc_facts_target <- function(ast, id, op) {
  kids <- rc_kids(ast, id)
  if (identical(op, "RIGHT_ASSIGN")) kids[[length(kids)]] else kids[[1L]]
}

# The source line of each node, trimmed; NA where the position is off the end.
rc_facts_source <- function(ast, line) {
  out <- rep(NA_character_, length(line))
  ok <- !is.na(line) & line >= 1L & line <= length(ast$lines)
  out[ok] <- ast$lines[line[ok]]
  trimws(out)
}
