# parse-error

The file does not parse with the Zig grammar zbc was built with, so
zbc reports each syntax error at its file:line:col and runs no other
rules on the file. The file counts as a problem: zbc exits 1.

This is not an invariant: it cannot be enabled, disabled or
suppressed. After the first syntax error the parser may report
follow-on errors that disappear once the first is fixed.

A common cause is code written for a different Zig version than the
one zbc was built with (for example, Zig 0.18 rejects `a % b / c`
without parentheses, which 0.17 accepts). Check with `zig fmt --check`
from the same Zig version.
