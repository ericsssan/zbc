// tagged-union-payload-early-exit — ericsssan/zbc#60.
//
// `x = .{ .Tag = try f() }` writes the tag before the payload; when the
// `try` propagates, `x` holds the new tag over the old payload bytes.
// A frame-local `x` is harmless unless something reads it on the way
// out.  Here `x.a.reg(reg)` hands `reg` a pointer into `x` (the `*A`
// receiver is `&x.a`) and the errdefer reads it.

const A = struct {
    n: u32 = 0,
    fn reg(a: *A, r: *Reg) void {
        r.p = a;
    }
};

const W = union(enum) { a: A, b: *u32 };

const Reg = struct {
    p: *A = undefined,
    fn deinit(r: *Reg) void {
        _ = r.p.n;
    }
};

fn init() !*u32 {
    return error.Failed;
}

// Bug: the address of `x.a` escapes into `reg`, and the errdefer reads
// it after the failed `try` has retagged `x` as `.b`.
pub fn escapes(reg: *Reg) !void {
    var x: W = .{ .a = .{} };
    x.a.reg(reg);
    errdefer reg.deinit();
    x = .{ .b = try init() }; // zbc-expect: tagged-union-payload-early-exit
}

// Control: nothing takes `x`'s address and no defer reads it, so `x`
// dies with the frame.  Should NOT fire.
pub fn frameLocal() !void {
    var x: W = .{ .a = .{} };
    _ = x.a.n;
    x = .{ .b = try init() }; // zbc-expect-not: tagged-union-payload-early-exit
}
