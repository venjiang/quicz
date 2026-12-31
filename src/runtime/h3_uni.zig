//! Receive-side HTTP/3 unidirectional stream classification (RFC 9114 §6.2).
const std = @import("std");
const packet = @import("../quic/packet.zig");
const buffer = @import("../quic/buffer.zig");
const StreamType = @import("../h3/frame.zig").StreamType;

pub const Types = std.AutoHashMap(u64, TypeReader);
pub const Buffers = std.AutoHashMap(u64, std.ArrayList(u8));

const TypeReader = struct {
    prefix: [8]u8 = undefined,
    len: usize = 0,
    kind: ?StreamType = null,

    fn read(self: *TypeReader, bytes: *[]const u8) !?StreamType {
        if (self.kind) |kind| return kind;
        const first = if (self.len == 0) bytes.*[0] else self.prefix[0];
        const width = @as(usize, 1) << @intCast(first >> 6);
        const n = @min(width - self.len, bytes.len);
        @memcpy(self.prefix[self.len..][0..n], bytes.*[0..n]);
        self.len += n;
        bytes.* = bytes.*[n..];
        if (self.len < width) return null;

        var reader = buffer.fixedReader(self.prefix[0..width]);
        self.kind = @fromBackingInt(@intCast((try packet.decodeVarInt(&reader)).value));
        return self.kind;
    }
};

/// Only control and QPACK streams need a payload buffer. Keep the type of
/// an ignored stream so later payload bytes cannot be mistaken for a header.
pub fn feed(types: *Types, buffers: *Buffers, sid: u64, bytes: []const u8) !?StreamType {
    if (bytes.len == 0) return null;
    const entry = try types.getOrPut(sid);
    if (!entry.found_existing) entry.value_ptr.* = .{};
    var payload = bytes;
    const kind = try entry.value_ptr.read(&payload) orelse return null;
    if (payload.len == 0) return null;
    switch (kind) {
        .control, .qpack_encoder, .qpack_decoder => {},
        else => return null,
    }
    const buf = try buffers.getOrPut(sid);
    if (!buf.found_existing) buf.value_ptr.* = .empty;
    try buf.value_ptr.appendSlice(buffers.allocator, payload);
    return kind;
}

pub fn finish(types: *Types, buffers: *Buffers, sid: u64) void {
    _ = types.remove(sid);
    if (buffers.fetchRemove(sid)) |entry| {
        var buf = entry.value;
        buf.deinit(buffers.allocator);
    }
}

test "unidirectional type consumes only the varint across every split" {
    const allocator = std.testing.allocator;
    var types = Types.init(allocator);
    defer types.deinit();
    var buffers = Buffers.init(allocator);
    defer buffers.deinit();
    const encodings = [_][]const u8{
        "\x02", "\x40\x02", "\x80\x00\x00\x02", "\xc0\x00\x00\x00\x00\x00\x00\x02",
    };
    for (encodings) |wire| {
        for (0..wire.len + 1) |split| {
            defer finish(&types, &buffers, 2);
            try std.testing.expect(try feed(&types, &buffers, 2, wire[0..split]) == null);
            try std.testing.expect(!buffers.contains(2));
            var tail: [9]u8 = undefined;
            const n = wire.len - split;
            @memcpy(tail[0..n], wire[split..]);
            tail[n] = 0x20;
            try std.testing.expectEqual(StreamType.qpack_encoder, (try feed(&types, &buffers, 2, tail[0 .. n + 1])).?);
            try std.testing.expectEqualSlices(u8, &.{0x20}, buffers.get(2).?.items);
        }
    }
}

test "unidirectional type keeps interleaved unknown and supported streams separate" {
    const allocator = std.testing.allocator;
    var types = Types.init(allocator);
    defer types.deinit();
    var buffers = Buffers.init(allocator);
    defer buffers.deinit();
    defer finish(&types, &buffers, 2);
    defer finish(&types, &buffers, 6);
    defer finish(&types, &buffers, 10);
    try std.testing.expect(try feed(&types, &buffers, 2, "\xc0") == null);
    try std.testing.expectEqual(StreamType.control, (try feed(&types, &buffers, 6, "\x00\x04\x00")).?);
    try std.testing.expect(try feed(&types, &buffers, 2, "\x00\x00\x00\x00\x00\x01\x02abc") == null);
    try std.testing.expect(try feed(&types, &buffers, 2, "\x02xyz") == null);
    try std.testing.expect(!buffers.contains(2));
    try std.testing.expectEqual(StreamType.qpack_decoder, (try feed(&types, &buffers, 10, "\x03\x01")).?);
    try std.testing.expectEqualSlices(u8, &.{ 4, 0 }, buffers.get(6).?.items);
}
