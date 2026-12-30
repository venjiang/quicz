//! A runtime receive queue. The owner holds the runtime lock for each access.
const std = @import("std");
const State = @This();

id: u64,
queue: std.ArrayList(u8) = .empty,
read_offset: usize = 0,
eof: bool = false,
eof_observed: bool = false,

/// EOF stays readable, but it wakes the driver only until the first EOF read.
pub fn ready(self: *const State) bool {
    return self.read_offset < self.queue.items.len or (self.eof and !self.eof_observed);
}

pub fn read(self: *State, buf: []u8) ?usize {
    const available = self.queue.items[self.read_offset..];
    if (available.len == 0) {
        if (!self.eof) return null;
        self.eof_observed = true;
        return 0;
    }
    const n = @min(buf.len, available.len);
    @memcpy(buf[0..n], available[0..n]);
    self.read_offset += n;
    if (self.read_offset == self.queue.items.len) {
        self.queue.clearRetainingCapacity();
        self.read_offset = 0;
    }
    return n;
}

test "runtime stream readiness lasts through the last byte and one EOF event" {
    var stream = State{ .id = 3 };
    defer stream.queue.deinit(std.testing.allocator);
    var buf: [1]u8 = undefined;
    try std.testing.expect(!stream.ready());
    try stream.queue.appendSlice(std.testing.allocator, "ab");
    stream.eof = true;
    for ("ab") |byte| {
        try std.testing.expect(stream.ready());
        try std.testing.expectEqual(@as(?usize, 1), stream.read(&buf));
        try std.testing.expectEqual(byte, buf[0]);
    }
    try std.testing.expect(stream.ready());
    for (0..2) |_| {
        try std.testing.expectEqual(@as(?usize, 0), stream.read(&buf));
        try std.testing.expect(!stream.ready());
    }
}
