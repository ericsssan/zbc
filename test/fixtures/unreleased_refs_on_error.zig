// unreleased-refs-on-error — a loop
// body acquires refcounted references via `<obj>.<addref>()` and a
// later `try` runs with no `errdefer` containing a release-class
// cleanup.  On the try's error path every reference leaks.

const std = @import("std");

const Part = struct {
    manager: Manager = .{},
    handle: u32 = 0,
    pub const Manager = struct {
        pub fn reference(_: *Manager) void {}
        pub fn release(_: *Manager) void {}
    };
};

const Assembly = struct {
    held: []*Part,
};

const Descriptor = struct {
    parts: ?[*]*Part,
    part_count: usize,
};

fn createHandleFallible() !u32 {
    return 0;
}

// Bug — should fire on `.reference()` call inside the loop.
pub fn initBuggy(allocator: std.mem.Allocator, desc: *const Descriptor) !*Assembly {
    var held = try allocator.alloc(*Part, desc.part_count);
    errdefer allocator.free(held);

    for (0..desc.part_count) |i| {
        const part: *Part = desc.parts.?[i];
        part.manager.reference(); // zbc-expect: unreleased-refs-on-error
        held[i] = part;
    }

    const handle = try createHandleFallible();
    _ = handle;
    const out = try allocator.create(Assembly);
    out.* = .{ .held = held };
    return out;
}

// Control 1 — `errdefer …release()` registered.  Should NOT fire.
pub fn initFixed(allocator: std.mem.Allocator, desc: *const Descriptor) !*Assembly {
    var held = try allocator.alloc(*Part, desc.part_count);
    errdefer allocator.free(held);

    var taken: usize = 0;
    errdefer for (held[0..taken]) |l| l.manager.release();

    for (0..desc.part_count) |i| {
        const part: *Part = desc.parts.?[i];
        part.manager.reference(); // zbc-expect-not: unreleased-refs-on-error
        held[i] = part;
        taken += 1;
    }

    const handle = try createHandleFallible();
    _ = handle;
    const out = try allocator.create(Assembly);
    out.* = .{ .held = held };
    return out;
}

// Control 2 — no `try` after the loop.  Should NOT fire (no error
// path that would leak the refs).
pub fn initNoTry(allocator: std.mem.Allocator, desc: *const Descriptor) !void {
    _ = allocator;
    for (0..desc.part_count) |i| {
        const part: *Part = desc.parts.?[i];
        part.manager.reference(); // zbc-expect-not: unreleased-refs-on-error
    }
}

// Control 3 — fn doesn't return an error union (no `try` at all).
// Should NOT fire.
pub fn initInfallible(desc: *const Descriptor) void {
    for (0..desc.part_count) |i| {
        const part: *Part = desc.parts.?[i];
        part.manager.reference(); // zbc-expect-not: unreleased-refs-on-error
    }
}
