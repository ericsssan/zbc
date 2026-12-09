//! Old spellings of renamed rule ids.
//!
//! When a rule id changes, existing `// zbc-disable-line: <old-id>`
//! comments and `--enable` / `--disable` lists would otherwise stop
//! matching silently.  Every place that reads a user-supplied rule id —
//! suppression comments, `config.invariantFromName`, and
//! `rule_catalog.lookup` (`--explain`) — passes it through `canonical`
//! first, so the old spelling keeps working.  Diagnostics always print
//! the current id.

const std = @import("std");

pub const Alias = struct {
    old: []const u8,
    new: []const u8,
};

pub const all = [_]Alias{
    // Renamed after 0.1.4 (#29) so the id matches its config tag
    // `recursive_parse_without_stack_check`.
    .{ .old = "recursive-parse-fn-without-stack-check", .new = "recursive-parse-without-stack-check" },
};

/// The current id for `id`: its replacement if `id` is an old
/// spelling, otherwise `id` unchanged.
pub fn canonical(id: []const u8) []const u8 {
    for (all) |a| {
        if (std.mem.eql(u8, a.old, id)) return a.new;
    }
    return id;
}

test "aliases: old id maps to the new one; anything else passes through" {
    try std.testing.expectEqualStrings(
        "recursive-parse-without-stack-check",
        canonical("recursive-parse-fn-without-stack-check"),
    );
    try std.testing.expectEqualStrings("heap-use-after-free", canonical("heap-use-after-free"));
    try std.testing.expectEqualStrings("not-a-rule", canonical("not-a-rule"));
}

test "aliases: no alias shadows or chains to another alias" {
    for (all, 0..) |a, i| {
        try std.testing.expect(!std.mem.eql(u8, a.old, a.new));
        for (all, 0..) |b, j| {
            if (i != j) try std.testing.expect(!std.mem.eql(u8, a.old, b.old));
            try std.testing.expect(!std.mem.eql(u8, a.new, b.old));
        }
    }
}
