// Receiver reads and address escapes for ericsssan/zbc#65, items 1 and 4.
const Payload = struct {
    callback: *const fn () u32 = value,
    n: u32 = 1,

    fn len(self: @This()) u32 {
        return self.n;
    }

    fn borrow(self: *const @This()) *const u32 {
        return &self.n;
    }
};

const State = union(enum) { ready: Payload, result: u32 };

fn value() u32 {
    return 1;
}

pub fn callbackField(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = state.ready.callback();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

pub fn valueReceiver(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = state.ready.len();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

pub fn separateLocal(out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    {
        var state: State = .{ .ready = .{} };
        out.* = state.ready.borrow();
        state.ready.n = value();
    }
    var state: State = .{ .ready = .{} };
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn pointerReceiver(out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    out.* = state.ready.borrow();
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn explicitAddress(register: *const fn (*const State) void, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    register(&state);
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

const BorrowingState = union(enum) {
    ready: struct { callback: *const fn (*const u32) void, n: u32 },
    result: u32,
};

pub fn groupedAddress(register: *const fn (*const u32) void, compute: *const fn () anyerror!u32) !u32 {
    var state: BorrowingState = .{ .ready = .{ .callback = register, .n = 1 } };
    state.ready.callback(&(state.ready.n));
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn groupedMask(mask: u32, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = mask & (state.ready.n);
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

pub fn groupedPointerReceiver(out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    out.* = (state).ready.borrow();
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn groupedValueReceiver(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = (state).ready.len();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

const IndexedState = union(enum) { ready: [2]Payload, result: u32 };

pub fn indexedPointerReceiver(i: usize, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: IndexedState = .{ .ready = .{ .{}, .{} } };
    out.* = state.ready[i].borrow();
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn indexedValueReceiver(i: usize, compute: *const fn () anyerror!u32) !u32 {
    var state: IndexedState = .{ .ready = .{ .{}, .{} } };
    const before = state.ready[i].len();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

const IndirectState = union(enum) { slice: []Payload, many: [*]Payload, result: u32 };

pub fn indexedSliceReceiver(items: []Payload, i: usize, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: IndirectState = .{ .slice = items };
    out.* = state.slice[i].borrow();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn indexedManyPointerReceiver(items: [*]Payload, i: usize, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: IndirectState = .{ .many = items };
    out.* = state.many[i].borrow();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn fieldBuiltinPointerReceiver(out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    out.* = @field(state, "ready").borrow();
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn fieldBuiltinValueReceiver(compute: *const fn () anyerror!u32) !u32 {
    var state: State = .{ .ready = .{} };
    const before = @field(state, "ready").len();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return before + state.result;
}

const NestedState = union(enum) { ready: struct { inner: Payload, shared: *const Payload }, result: u32 };

pub fn fieldBuiltinMixedReceiver(shared: *const Payload, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: NestedState = .{ .ready = .{ .inner = .{}, .shared = shared } };
    out.* = @field(state.ready, "inner").borrow();
    state = .{ .result = try compute() }; // zbc-expect: tagged-union-payload-early-exit
    return state.result;
}

pub fn fieldBuiltinSharedReceiver(shared: *const Payload, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: NestedState = .{ .ready = .{ .inner = .{}, .shared = shared } };
    out.* = @field(state, "ready").shared.borrow();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn sharedReceiver(shared: *const Payload, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: NestedState = .{ .ready = .{ .inner = .{}, .shared = shared } };
    out.* = state.ready.shared.borrow();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

const PointersState = union(enum) { ready: [2]*const Payload, result: u32 };

pub fn pointerElementReceiver(items: [2]*const Payload, i: usize, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: PointersState = .{ .ready = items };
    out.* = state.ready[i].borrow();
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn capturedSharedReceiver(shared: *const Payload, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: NestedState = .{ .ready = .{ .inner = .{}, .shared = shared } };
    switch (state) {
        .ready => |*payload| out.* = payload.shared.borrow(),
        .result => {},
    }
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}

pub fn sharedAddress(shared: *const Payload, out: **const u32, compute: *const fn () anyerror!u32) !u32 {
    var state: NestedState = .{ .ready = .{ .inner = .{}, .shared = shared } };
    out.* = &state.ready.shared.n;
    state = .{ .result = try compute() }; // zbc-expect-not: tagged-union-payload-early-exit
    return state.result;
}
