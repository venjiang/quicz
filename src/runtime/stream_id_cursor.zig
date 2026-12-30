//! Cursor over an append-only list of receive streams. Start a new cursor
//! for each pass. No reference to the list survives a lock release.
const std = @import("std");
const Cursor = @This();
const Record = @import("stream_recv_state.zig");

offset: usize = 0,
end: usize = std.math.maxInt(usize),
ready_only: bool = false,

/// Copy at most one page under the runtime lock. An empty page can precede
/// a readable stream. Only null marks the end of the snapshot.
pub fn next(self: *Cursor, records: []const Record, out: []u64) ?[]const u64 {
    self.end = @min(self.end, records.len);
    if (self.offset >= self.end or out.len == 0) return null;
    const count = @min(out.len, self.end - self.offset);
    var written: usize = 0;
    for (records[self.offset..][0..count]) |*stream| {
        if (self.ready_only and !stream.ready()) continue;
        out[written] = stream.id;
        written += 1;
    }
    self.offset += count;
    return out[0..written];
}

test "stream ID cursor finishes the current snapshot before new arrivals" {
    const records = [_]Record{ .{ .id = 0 }, .{ .id = 4 }, .{ .id = 8, .eof = true }, .{ .id = 12 } };
    var out: [2]u64 = undefined;
    var cursor = Cursor{ .ready_only = true };
    try std.testing.expectEqual(0, cursor.next(records[0..3], &out).?.len);
    try std.testing.expectEqualSlices(u64, &.{8}, cursor.next(&records, &out).?);
    try std.testing.expect(cursor.next(&records, &out) == null);
    cursor = .{};
    try std.testing.expectEqualSlices(u64, &.{ 0, 4 }, cursor.next(&records, &out).?);
    try std.testing.expectEqualSlices(u64, &.{ 8, 12 }, cursor.next(&records, &out).?);
    try std.testing.expect(cursor.next(&records, &out) == null);
}
