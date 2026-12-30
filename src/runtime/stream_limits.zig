//! Initial stream counts that the runtime advertises to its peer.
const std = @import("std");
const max_stream_count = @import("../quic/protocol_limits.zig").max_stream_count;
const StreamLimits = @This();

initial_max_streams_bidi: u64 = 128,
initial_max_streams_uni: u64 = 128,

pub fn validate(self: StreamLimits, alpn: []const []const u8) error{InvalidStream}!void {
    if (self.initial_max_streams_bidi > max_stream_count or self.initial_max_streams_uni > max_stream_count)
        return error.InvalidStream;
    // RFC 9114 section 6.2 requires a control stream and two QPACK streams.
    if (self.initial_max_streams_uni < 3) {
        for (alpn) |protocol| {
            if (std.mem.eql(u8, protocol, "h3")) return error.InvalidStream;
        }
    }
}
