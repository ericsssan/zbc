// borrowed-slice-into-out-param — oven-sh/bun#30151 + #30223 +
// #25563 class.  `defer X.deinit()` + a write into a pointer
// out-param using X → out-param dangles when defer fires.

const std = @import("std");

// Like bun's `ZigString.init(slice)`, the result points into its
// argument.  (A stub that ignores its argument is rightly treated as
// returning independent memory, and the rule stays quiet.)
const ZigString = struct {
    ptr: [*]const u8,
    len: usize,
    pub fn init(buf: Utf8Buf) ZigString {
        return .{ .ptr = buf.bytes.ptr, .len = buf.bytes.len };
    }
};

const Utf8Buf = struct {
    bytes: []const u8 = "",
    pub fn deinit(_: *Utf8Buf) void {}
};

// Bug — `defer specifier_utf8.deinit()` + `query_string.* =
// ZigString.init(specifier_utf8)` → out-param dangles.
pub fn parseBuggy(query_string: *ZigString) !void {
    var specifier_utf8 = Utf8Buf{};
    defer specifier_utf8.deinit();
    query_string.* = ZigString.init(specifier_utf8); // zbc-expect: borrowed-slice-into-out-param
}

// Control — same defer, but the out-param value is cloned with
// a separate allocator's `dupe`.  Should fire (rule can't tell
// from syntax that this is a clone).  Reviewer triages.
// pub fn parseUnclear(query_string: *ZigString, alloc: std.mem.Allocator) !void {
//     var specifier_utf8 = Utf8Buf{};
//     defer specifier_utf8.deinit();
//     query_string.* = ZigString.init(try alloc.dupe(u8, specifier_utf8.bytes));
// }

// Control — no defer, no fire.
pub fn parseSafe(out: *ZigString, src: Utf8Buf) !void {
    out.* = ZigString.init(src); // zbc-expect-not: borrowed-slice-into-out-param
}
