// publish-then-touch-self — oven-sh/bun#29128 + #31177 + #30185 class.
// After handing `this`/`self` to a concurrent queue / thread pool,
// the consumer thread may free the object before any further
// access from the publisher's side completes.

const std = @import("std");

const TranspilerStore = struct {
    queue: Queue,
    const Queue = struct {
        pub fn push(_: *Queue, _: anytype) void {}
    };
};

// The rule only reports when `this` can be freed on its own: the type
// has a method that destroys its receiver (bun's job types do).
const Self = struct {
    vm: usize,
    x: u32,

    pub fn deinit(this: *Self, allocator: std.mem.Allocator) void {
        allocator.destroy(this);
    }

    // Bug — fires on `this.vm`.
    pub fn dispatchBuggy(this: *Self, store: *TranspilerStore) void {
        store.queue.push(this);
        _ = this.vm; // zbc-expect: publish-then-touch-self
    }

    // Control — read hoisted into a local BEFORE the publish.
    // Should NOT fire.
    pub fn dispatchFixed(this: *Self, store: *TranspilerStore) void {
        const vm = this.vm; // zbc-expect-not: publish-then-touch-self
        _ = vm;
        store.queue.push(this);
    }

    // Bug — `enqueueTaskConcurrent`-style method name signal.
    pub fn workBuggy(self: *Self, loop: anytype) void {
        loop.enqueueTaskConcurrent(self);
        _ = self.x; // zbc-expect: publish-then-touch-self
    }

    // Control — non-concurrent receiver (`list.append`) and no
    // concurrent method name → no fire.
    pub fn collectOk(self: *Self, list: anytype) void {
        list.append(self);
        _ = self.x; // zbc-expect-not: publish-then-touch-self
    }
};
