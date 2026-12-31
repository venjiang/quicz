//! HTTP/3 server driver over `runtime.Server` (std.Io.Threaded).
//!
//! Wraps the transport-agnostic `h3.H3Server` state machine in a per-connection
//! event loop. It polls every active stream non-blockingly, routes peer
//! unidirectional streams (control / QPACK encoder / QPACK decoder) by their
//! type prefix, buffers request streams until a complete HEADERS frame, and
//! feeds the state machine. It parks on `waitStreamActivity` so it never
//! blocks on a single stream and starves the QPACK control flow, matching the
//! event-driven shape of quic-zig's `poll()` and zttp's `pumpAll()`.

const std = @import("std");
const StreamIdCursor = @import("stream_id_cursor.zig");
const uni = @import("h3_uni.zig");
const runtime_server = @import("server.zig");
const h3_server = @import("../h3/server.zig");
const h3_connection = @import("../h3/connection.zig");
const h3_frame = @import("../h3/frame.zig");
const qpack = @import("../h3/qpack.zig");

const Server = runtime_server.Server;
const H3State = h3_server.H3Server;
const log = std.log.scoped(.h3_runtime_server);

pub const H3Server = struct {
    allocator: std.mem.Allocator,
    server: *Server,
    conn_id: u64,
    handler: h3_server.RequestHandler,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
    adapter: H3State.H3ServerConnection = undefined,
    h3: H3State = undefined,
    h3_started: bool = false,
    uni_types: uni.Types,
    uni_buffers: uni.Buffers,
    /// Buffered bytes per bidi request stream until a complete HEADERS frame.
    request_buffers: std.AutoHashMap(u64, std.ArrayList(u8)),
    /// Bidi streams already served or abandoned; later bytes are ignored.
    served: std.AutoHashMap(u64, void),
    buf: [8192]u8 = undefined,
    control_wire: [8192]u8 = undefined,
    stream_ids: [128]u64 = undefined,

    pub fn init(
        allocator: std.mem.Allocator,
        server: *Server,
        conn_id: u64,
        handler: h3_server.RequestHandler,
        qpack_max_table_capacity: u64,
        qpack_blocked_streams: u64,
    ) H3Server {
        return .{
            .allocator = allocator,
            .server = server,
            .conn_id = conn_id,
            .handler = handler,
            .qpack_max_table_capacity = qpack_max_table_capacity,
            .qpack_blocked_streams = qpack_blocked_streams,
            .uni_types = uni.Types.init(allocator),
            .uni_buffers = uni.Buffers.init(allocator),
            .request_buffers = std.AutoHashMap(u64, std.ArrayList(u8)).init(allocator),
            .served = std.AutoHashMap(u64, void).init(allocator),
        };
    }

    pub fn deinit(self: *H3Server) void {
        if (self.h3_started) self.h3.deinit();
        self.uni_types.deinit();
        var it = self.uni_buffers.valueIterator();
        while (it.next()) |b| b.deinit(self.allocator);
        self.uni_buffers.deinit();
        var rit = self.request_buffers.valueIterator();
        while (rit.next()) |b| b.deinit(self.allocator);
        self.request_buffers.deinit();
        self.served.deinit();
    }

    /// Run the per-connection HTTP/3 serve loop until the connection closes or
    /// the runtime cancels the handler task.
    pub fn run(self: *H3Server) std.Io.Cancelable!void {
        self.runInternal() catch |e| {
            if (e == error.QpackEncoderStreamInvalidStaticIndex) {
                self.server.closeConnection(self.conn_id, @intFromEnum(h3_connection.ErrorCode.qpack_encoder_stream_error));
                return;
            }
            if (e != error.Canceled and e != error.ConnectionClosed and e != error.NoConnection) {
                log.err("connection {d}: h3 serve: {}", .{ self.conn_id, e });
            }
        };
    }

    fn runInternal(self: *H3Server) !void {
        self.adapter = .{
            .openUniStreamFn = Adapter.openUni,
            .sendOnStreamFn = Adapter.send,
            .recvOnStreamFn = Adapter.recv,
            .ctx = self,
        };
        self.h3 = try H3State.init(&self.adapter, self.handler, self.allocator, self.qpack_max_table_capacity, self.qpack_blocked_streams);
        self.h3_started = true;
        // Enable dynamic QPACK before any request. The encoder capacity starts
        // at zero until the peer SETTINGS raise it (RFC 9204 §3.2.3).
        try self.h3.enableQpackDynamic(@intCast(self.qpack_max_table_capacity));
        while (true) {
            const activity = try self.drainPeerStreams();
            // Drain any pending chunked response bodies (recovering chunks that
            // were flow-control-blocked earlier) before parking.
            try self.h3.pumpResponses();
            if (!activity) {
                self.server.waitStreamActivity(self.conn_id) catch return;
            }
        }
    }

    fn drainPeerStreams(self: *H3Server) !bool {
        var activity = false;
        // Clear registrations before taking the receive snapshot.
        while (try self.server.tryAcceptStreamId(self.conn_id)) |_| {}
        var cursor = StreamIdCursor{ .ready_only = true };
        while (self.server.connStreamIdsPage(self.conn_id, &cursor, &self.stream_ids)) |ids| {
            for (ids) |sid| activity = (try self.pollStream(sid)) or activity;
        }
        return activity;
    }

    fn pollStream(self: *H3Server, sid: u64) !bool {
        var did = false;
        while (true) {
            const r = try self.server.tryReceiveStreamData(self.conn_id, sid, &self.buf);
            if (r == null) break;
            did = true;
            if (r.? == 0) {
                try self.finishStream(sid);
                break;
            }
            if ((sid & 2) != 0) {
                try self.feedUni(sid, self.buf[0..r.?]);
            } else {
                try self.feedRequest(sid, self.buf[0..r.?]);
            }
        }
        return did;
    }

    fn feedUni(self: *H3Server, sid: u64, data: []const u8) !void {
        const kind = try uni.feed(&self.uni_types, &self.uni_buffers, sid, data) orelse return;
        switch (kind) {
            .control => try self.processControl(sid),
            .qpack_encoder => try self.processEncoderStream(sid),
            .qpack_decoder => try self.processDecoderStream(sid),
            else => unreachable,
        }
    }

    fn processControl(self: *H3Server, sid: u64) !void {
        const buf = self.uni_buffers.getPtr(sid).?;
        while (true) {
            const frame = h3_frame.decodeFrame(buf.items) catch |e| switch (e) {
                error.IncompleteFrame => return,
                else => return e,
            };
            // Feed one complete control frame (prefixed with the stream type)
            // so the state machine applies SETTINGS/GOAWAY without re-parsing.
            if (1 + frame.consumed > self.control_wire.len) return error.ControlFrameTooLarge;
            self.control_wire[0] = 0x00;
            @memcpy(self.control_wire[1 .. 1 + frame.consumed], buf.items[0..frame.consumed]);
            try self.h3.processPeerControlStream(self.control_wire[0 .. 1 + frame.consumed]);
            if (frame.consumed == buf.items.len) {
                buf.clearRetainingCapacity();
                return;
            }
            std.mem.copyForwards(u8, buf.items[0 .. buf.items.len - frame.consumed], buf.items[frame.consumed..]);
            buf.shrinkRetainingCapacity(buf.items.len - frame.consumed);
        }
    }

    fn processEncoderStream(self: *H3Server, sid: u64) !void {
        const buf = self.uni_buffers.getPtr(sid).?;
        const consumed = qpack.encoderStreamConsumedLength(buf.items) catch |e| switch (e) {
            error.IncompleteString => return,
            else => return e,
        };
        if (consumed == 0) return;
        try self.h3.processPeerEncoderStream(buf.items[0..consumed]);
        if (consumed == buf.items.len) {
            buf.clearRetainingCapacity();
        } else {
            std.mem.copyForwards(u8, buf.items[0 .. buf.items.len - consumed], buf.items[consumed..]);
            buf.shrinkRetainingCapacity(buf.items.len - consumed);
        }
    }

    fn processDecoderStream(self: *H3Server, sid: u64) !void {
        const buf = self.uni_buffers.getPtr(sid).?;
        const consumed = qpack.decoderStreamConsumedLength(buf.items) catch |e| switch (e) {
            error.IncompleteString => return,
            else => return e,
        };
        if (consumed == 0) return;
        try self.h3.processPeerDecoderStream(buf.items[0..consumed]);
        if (consumed == buf.items.len) {
            buf.clearRetainingCapacity();
        } else {
            std.mem.copyForwards(u8, buf.items[0 .. buf.items.len - consumed], buf.items[consumed..]);
            buf.shrinkRetainingCapacity(buf.items.len - consumed);
        }
    }

    fn feedRequest(self: *H3Server, sid: u64, data: []const u8) !void {
        if (self.served.contains(sid)) return;
        const gop = try self.request_buffers.getOrPut(sid);
        if (!gop.found_existing) gop.value_ptr.* = std.ArrayList(u8).empty;
        try gop.value_ptr.appendSlice(self.allocator, data);
        try self.pumpRequest(sid);
    }

    /// Feed the buffered request bytes (HEADERS + DATA) into the state machine,
    /// shrinking the buffer by the consumed amount so a partial frame at the
    /// tail survives until the next datagram. A request body that exceeds the
    /// server cap is rejected with 413 + STOP_SENDING(H3_EXCESSIVE_LOAD).
    fn pumpRequest(self: *H3Server, sid: u64) !void {
        if (self.served.contains(sid)) return;
        const buf = self.request_buffers.getPtr(sid) orelse return;
        const r = self.h3.feedRequestData(sid, buf.items, false) catch |e| {
            if (e == error.RequestBodyTooLarge) {
                try self.h3.sendSimpleError(sid, 413);
                try self.h3.cancelStream(sid);
                self.server.stopSendingRequest(self.conn_id, sid, 0x101) catch {}; // H3_EXCESSIVE_LOAD
                self.releaseRequest(sid);
                return;
            }
            return e;
        };
        if (r.consumed > 0) {
            if (r.consumed == buf.items.len) {
                buf.clearRetainingCapacity();
            } else {
                std.mem.copyForwards(u8, buf.items[0 .. buf.items.len - r.consumed], buf.items[r.consumed..]);
                buf.shrinkRetainingCapacity(buf.items.len - r.consumed);
            }
        }
    }

    /// Peer FIN: the request body is complete, so feed an empty datum with
    /// `fin` to run the handler and start the response.
    fn finishStream(self: *H3Server, sid: u64) !void {
        if ((sid & 2) != 0) return uni.finish(&self.uni_types, &self.uni_buffers, sid);
        if (self.served.contains(sid)) return;
        _ = try self.h3.feedRequestData(sid, &.{}, true);
        try self.served.put(sid, {});
        self.releaseRequest(sid);
    }

    fn releaseRequest(self: *H3Server, sid: u64) void {
        if (self.request_buffers.fetchRemove(sid)) |kv| {
            var b = kv.value;
            b.deinit(self.allocator);
        }
    }
};

const Adapter = struct {
    fn openUni(ctx: *anyopaque) anyerror!u64 {
        const self: *H3Server = @ptrCast(@alignCast(ctx));
        return self.server.openUniStreamRequest(self.conn_id);
    }
    fn send(ctx: *anyopaque, stream_id: u64, data: []const u8, fin: bool) anyerror!void {
        const self: *H3Server = @ptrCast(@alignCast(ctx));
        return self.server.sendStreamData(self.conn_id, stream_id, data, fin);
    }
    fn recv(ctx: *anyopaque, stream_id: u64, buf: []u8) anyerror!?usize {
        const self: *H3Server = @ptrCast(@alignCast(ctx));
        return self.server.tryReceiveStreamData(self.conn_id, stream_id, buf);
    }
};

test "H3 server discards unknown stream payloads across reads and releases state on FIN" {
    var server: Server = undefined;
    const handler = struct {
        fn handle(_: @import("../h3/request.zig").DecodedRequest) @import("../h3/request.zig").Response {
            unreachable;
        }
    }.handle;
    var driver = H3Server.init(std.testing.allocator, &server, 1, handler, 4096, 8);
    defer driver.deinit();

    try driver.feedUni(2, "\x21ignore");
    const chunk: [512]u8 = @splat(0);
    for (0..16) |_| try driver.feedUni(2, &chunk);
    try std.testing.expect(!driver.uni_buffers.contains(2));
    try std.testing.expect(driver.uni_types.contains(2));
    try driver.finishStream(2);
    try std.testing.expect(!driver.uni_types.contains(2));
    try std.testing.expect(!driver.uni_buffers.contains(2));
}

test "H3 server drains stream records across snapshot boundaries" {
    const allocator = std.testing.allocator;
    var server = try Server.init(allocator, std.testing.io, .{
        .port = 0,
        .alpn = &.{},
        .cert_der = &.{},
        .private_key = &.{},
        .max_connections = 1,
    });
    defer server.deinit();
    var transport = try @import("../quic/connection.zig").Connection.init(allocator, .server, .{});
    defer transport.deinit();
    const state = try allocator.create(@TypeOf(server.conns.get(1).?.*));
    state.* = .{ .handle = 1, .conn = &transport, .peer = .{ .ip4 = .loopback(0) } };
    server.conns.put(1, state) catch |err| {
        allocator.destroy(state);
        return err;
    };
    const handler = struct {
        fn handle(_: @import("../h3/request.zig").DecodedRequest) @import("../h3/request.zig").Response {
            unreachable;
        }
    }.handle;
    var driver = H3Server.init(allocator, &server, 1, handler, 4096, 8);
    defer driver.deinit();

    // Leave earlier records in place as the connection receives more streams.
    for ([_]usize{ 127, 128, 256 }, 0..) |index, sequence| {
        while (state.recv_streams.items.len < index) {
            try state.recv_streams.append(allocator, .{ .id = state.recv_streams.items.len * 4 });
        }
        const sid = sequence * 4 + 2;
        try state.recv_streams.append(allocator, .{ .id = sid });
        try state.pending_streams.append(allocator, sid);
        const stream = &state.recv_streams.items[index];
        for ([_][]const u8{ "\x40", "\x21abc", "defg" }) |part| {
            try stream.queue.appendSlice(allocator, part);
            _ = try driver.drainPeerStreams();
            try std.testing.expectEqual(0, stream.queue.items.len);
        }
        try std.testing.expect(driver.uni_types.contains(sid));
        try std.testing.expect(!driver.uni_buffers.contains(sid));
        stream.eof = true;
        _ = try driver.drainPeerStreams();
        try std.testing.expect(!driver.uni_types.contains(sid));
        try std.testing.expect(!(try driver.drainPeerStreams()));
        var buf: [1]u8 = undefined;
        try std.testing.expectEqual(@as(?usize, 0), try server.tryReceiveStreamData(1, sid, &buf));
        try std.testing.expect(!(try driver.drainPeerStreams()));
    }
    // A previously read FIN must not hide connection closure from the waiter.
    @atomicStore(bool, &state.closing_or_closed, true, .release);
    try std.testing.expectError(error.ConnectionClosed, server.waitStreamActivity(1));
}
