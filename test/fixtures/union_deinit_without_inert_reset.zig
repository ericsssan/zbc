// union-deinit-without-inert-reset — ghostty osc.zig class.
// A switch arm in a reset/clear/end-style fn deinit's a union
// payload but doesn't retag the union to an inert variant.  The
// next call to the same fn re-fires the arm and double-frees.

const std = @import("std");

const List = struct { pub fn deinit(_: *List) void {} };

const Command = union(enum) {
    kitty_color_protocol: struct { list: List },
    hyperlink_end: void,
    none: void,
};

const Parser = struct {
    command: Command = .{ .none = {} },

    // Bug — fires on `.kitty_color_protocol`.  The rule only checks
    // fns that are re-entrant by name (`end` / `reset*` / `clear*`),
    // as in ghostty's osc.zig `end()`.
    pub fn end(self: *Parser) void {
        switch (self.command) {
            .kitty_color_protocol => |*v| { // zbc-expect: union-deinit-without-inert-reset
                v.list.deinit();
            },
            else => {},
        }
    }

    // Control 1 — with retag, in a fn the rule checks.  Should NOT fire.
    pub fn reset(self: *Parser) void {
        switch (self.command) {
            .kitty_color_protocol => |*v| { // zbc-expect-not: union-deinit-without-inert-reset
                v.list.deinit();
                self.command = .{ .hyperlink_end = {} };
            },
            else => {},
        }
    }

    // Control 2 — `deinit` is single-shot, missing retag is fine.
    pub fn deinit(self: *Parser) void {
        switch (self.command) {
            .kitty_color_protocol => |*v| v.list.deinit(), // zbc-expect-not: union-deinit-without-inert-reset
            else => {},
        }
    }

    // Control 3 — arm without capture; rule doesn't know what to
    // scan, skips.
    pub fn resetNoCapture(self: *Parser) void {
        switch (self.command) {
            .kitty_color_protocol => doStuff(), // zbc-expect-not: union-deinit-without-inert-reset
            else => {},
        }
    }
};

fn doStuff() void {}
