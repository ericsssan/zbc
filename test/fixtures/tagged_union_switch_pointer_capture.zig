// Switch pointer captures for ericsssan/zbc#65, item 3.
const Payload = struct {
    n: u32 = 1,

    fn register(self: *const @This(), out: **const u32) void {
        out.* = &self.n;
    }

    fn count(self: @This()) u32 {
        return self.n;
    }
};

const State = union(enum) { ready: Payload, result: u32 };

pub fn pointerReceiver(out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    switch (state) {
        .ready => |*payload| payload.register(out),
        .result => {},
    }
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn readOnly(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = switch (state) {
        .ready => |*payload| payload.n + payload.count(),
        .result => |result| result,
    };
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

pub fn storeCapture(out: **const Payload, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    switch (state) {
        .ready => |*payload| out.* = payload,
        .result => {},
    }
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn groupedRead(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = switch (state) {
        .ready => |*payload| (payload).n + payload.count() + ((payload)).count(),
        .result => |result| result,
    };
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

pub fn groupedStore(out: **const Payload, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    switch (state) {
        .ready => |*payload| out.* = ((payload)),
        .result => {},
    }
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn groupedPass(register: *const fn (*const Payload) Payload, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = switch (state) {
        .ready => |*payload| register((payload)).n,
        .result => |result| result,
    };
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return before + state.result;
}
