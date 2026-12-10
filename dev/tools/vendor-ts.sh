#!/bin/sh
# Copy the tree-sitter runtime and pinned grammars from clones in $1
# (default ~/tmp/tsg) into src/ts. Re-run after bumping a grammar; record
# the commit in inst/COPYRIGHTS.
set -eu
SRC=${1:-$HOME/tmp/tsg}
cd "$(dirname "$0")/../.."
rm -rf src/ts && mkdir -p src/ts/lib
cp -R "$SRC/tree-sitter/lib/src" src/ts/lib/src
cp -R "$SRC/tree-sitter/lib/include" src/ts/lib/include
rm -rf src/ts/lib/src/wasm-stdlib src/ts/lib/src/tree_sitter_wasm.def src/ts/lib/src/tree_sitter.def
cp "$SRC/tree-sitter/LICENSE" src/ts/lib/LICENSE
: > src/ts/PINS
printf 'tree-sitter %s\n' "$(git -C "$SRC/tree-sitter" rev-parse HEAD)" >> src/ts/PINS
for spec in python:tree-sitter-python c:tree-sitter-c cpp:tree-sitter-cpp \
  javascript:tree-sitter-javascript typescript:tree-sitter-typescript/typescript \
  java:tree-sitter-java php:tree-sitter-php/php go:tree-sitter-go \
  bash:tree-sitter-bash rust:tree-sitter-rust html:tree-sitter-html \
  dockerfile:tree-sitter-dockerfile yaml:tree-sitter-yaml r:tree-sitter-r; do
  lang=${spec%%:*}; dir=$SRC/${spec#*:}
  mkdir -p src/ts/$lang
  cp "$dir/src/parser.c" src/ts/$lang/
  [ -f "$dir/src/scanner.c" ] && cp "$dir/src/scanner.c" src/ts/$lang/
  for extra in tag.h schema.core.c; do [ -f "$dir/src/$extra" ] && cp "$dir/src/$extra" src/ts/$lang/; done
  cp -R "$dir/src/tree_sitter" src/ts/$lang/
  repo=${spec#*:}; repo=${repo%%/*}
  cp "$SRC/$repo/LICENSE" src/ts/$lang/LICENSE
  printf '%s %s %s\n' "$lang" "$repo" "$(git -C "$SRC/$repo" rev-parse HEAD)" >> src/ts/PINS
done
# R packages may not write to stderr from compiled code: the runtime's
# allocation-failure messages and its debug graph default are dropped.
sed -i '/fprintf(stderr, "tree-sitter failed to/d' src/ts/lib/src/alloc.c
sed -i 's/if (!f) f = stderr;/if (!f) return false;/' src/ts/lib/src/stack.c
for lang in typescript php; do
  cp "$SRC/tree-sitter-$lang/common/scanner.h" src/ts/$lang/common_scanner.h
  sed -i 's|"../../common/scanner.h"|"common_scanner.h"|' src/ts/$lang/scanner.c
done
