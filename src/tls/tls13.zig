const std = @import("std");
const crypto = std.crypto;
const builtin = @import("builtin");

const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const Sha512 = crypto.hash.sha2.Sha512;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const X25519 = crypto.dh.X25519;
const Certificate = crypto.Certificate;
const EcdsaP256Sha256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384Sha384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = crypto.sign.Ed25519;
const SignatureScheme = crypto.tls.SignatureScheme;
const RsaModulus = crypto.ff.Modulus(4096);

pub const secret_len: usize = 32;
const key_len: usize = 16;
const iv_len: usize = 12;
const hp_len: usize = 16;

/// SHA-256 transcript hash for TLS 1.3 handshake messages (RFC 8446 §4.4.1).
pub const TranscriptHash = struct {
    state: Sha256,

    pub fn init() TranscriptHash {
        return .{ .state = Sha256.init(.{}) };
    }

    pub fn update(self: *TranscriptHash, msg: []const u8) void {
        self.state.update(msg);
    }

    pub fn current(self: *const TranscriptHash) [32]u8 {
        var copy = self.state;
        return copy.finalResult();
    }
};

/// TLS 1.3 key schedule (RFC 8446 §7.1).
pub const KeySchedule = struct {
    early_secret: [secret_len]u8,
    handshake_secret: [secret_len]u8 = undefined,
    master_secret: [secret_len]u8 = undefined,

    client_handshake_traffic_secret: [secret_len]u8 = undefined,
    server_handshake_traffic_secret: [secret_len]u8 = undefined,
    client_app_traffic_secret: [secret_len]u8 = undefined,
    server_app_traffic_secret: [secret_len]u8 = undefined,

    handshake_secret_derived: bool = false,
    app_secret_derived: bool = false,

    /// Initialize with no PSK (early_secret = HKDF-Extract(0, 0)).
    pub fn init() KeySchedule {
        const zeros = @as([secret_len]u8, @splat(0));
        return .{
            .early_secret = HkdfSha256.extract(&zeros, &zeros),
        };
    }

    /// Initialize with a PSK (early_secret = HKDF-Extract(0, PSK)).
    pub fn initWithPsk(psk: [secret_len]u8) KeySchedule {
        const salt = @as([secret_len]u8, @splat(0));
        return .{
            .early_secret = HkdfSha256.extract(&salt, &psk),
        };
    }

    /// Derive handshake traffic secrets from the ECDHE shared secret and
    /// the transcript hash up to the ServerHello (RFC 8446 §7.1).
    pub fn deriveHandshakeSecrets(
        self: *KeySchedule,
        shared_secret: []const u8,
        transcript_hash: [32]u8,
    ) void {
        var empty_hash: [32]u8 = undefined;
        Sha256.hash(&.{}, &empty_hash, .{});
        const derived_secret = expandLabel(self.early_secret, "derived", &empty_hash, secret_len);
        self.handshake_secret = HkdfSha256.extract(&derived_secret, shared_secret);
        self.client_handshake_traffic_secret = expandLabel(
            self.handshake_secret,
            "c hs traffic",
            &transcript_hash,
            secret_len,
        );
        self.server_handshake_traffic_secret = expandLabel(
            self.handshake_secret,
            "s hs traffic",
            &transcript_hash,
            secret_len,
        );
        self.handshake_secret_derived = true;
    }

    /// Derive application traffic secrets from the transcript hash up to the
    /// server Finished (RFC 8446 §7.1).
    pub fn deriveAppSecrets(self: *KeySchedule, transcript_hash: [32]u8) void {
        var empty_hash: [32]u8 = undefined;
        Sha256.hash(&.{}, &empty_hash, .{});
        const derived_secret = expandLabel(self.handshake_secret, "derived", &empty_hash, secret_len);
        const zeros = @as([secret_len]u8, @splat(0));
        self.master_secret = HkdfSha256.extract(&derived_secret, &zeros);
        self.client_app_traffic_secret = expandLabel(
            self.master_secret,
            "c ap traffic",
            &transcript_hash,
            secret_len,
        );
        self.server_app_traffic_secret = expandLabel(
            self.master_secret,
            "s ap traffic",
            &transcript_hash,
            secret_len,
        );
        self.app_secret_derived = true;
    }

    /// Derive the resumption master secret (RFC 8446 §7.1). Used to derive
    /// PSK values for session resumption and 0-RTT early data.
    pub fn deriveResumptionMasterSecret(self: *const KeySchedule, transcript_hash: [32]u8) [secret_len]u8 {
        return expandLabel(self.master_secret, "res master", &transcript_hash, secret_len);
    }

    /// Derive a PSK from the resumption master secret and a NewSessionTicket
    /// nonce (RFC 8446 §8.1). The resulting PSK seeds `initWithPsk` for a
    /// resumed session that can send 0-RTT early data.
    pub fn derivePskFromTicket(resumption_master_secret: [secret_len]u8, ticket_nonce: []const u8) [secret_len]u8 {
        return expandLabel(resumption_master_secret, "resumption", ticket_nonce, secret_len);
    }

    /// Derive the client early traffic secret for 0-RTT early data
    /// (RFC 8446 §7.1). Requires a PSK-based early secret (`initWithPsk`);
    /// with a no-PSK schedule the result is not useful for 0-RTT.
    pub fn deriveEarlyTrafficSecret(self: *const KeySchedule, transcript_hash: [32]u8) [secret_len]u8 {
        return expandLabel(self.early_secret, "c e traffic", &transcript_hash, secret_len);
    }

    /// Derive the resumption binder key for the PSK binder in a
    /// pre_shared_key extension (RFC 8446 §7.1). Requires a PSK-based
    /// early secret; feeds `computeFinishedVerifyData` to produce the
    /// binder HMAC over the ClientHello transcript truncated at the binder.
    pub fn deriveBinderKey(self: *const KeySchedule) [secret_len]u8 {
        return expandLabel(self.early_secret, "res binder", &.{}, secret_len);
    }

    /// Derive QUIC packet protection keys from a traffic secret (RFC 9001 §5.1).
    pub fn deriveQuicKeys(
        traffic_secret: [secret_len]u8,
    ) struct { key: [key_len]u8, iv: [iv_len]u8, hp: [hp_len]u8 } {
        return .{
            .key = expandLabel(traffic_secret, "quic key", &.{}, key_len),
            .iv = expandLabel(traffic_secret, "quic iv", &.{}, iv_len),
            .hp = expandLabel(traffic_secret, "quic hp", &.{}, hp_len),
        };
    }

    /// Compute the Finished verify_data (RFC 8446 §4.4.4).
    pub fn computeFinishedVerifyData(
        base_key: [secret_len]u8,
        transcript_hash: [32]u8,
    ) [32]u8 {
        const finished_key = expandLabel(base_key, "finished", &.{}, secret_len);
        var out: [32]u8 = undefined;
        HmacSha256.create(&out, &transcript_hash, &finished_key);
        return out;
    }
};

/// QUIC encryption level (maps to packet number spaces).
pub const EncryptionLevel = enum(u8) {
    initial = 0,
    early_data,
    handshake,
    application,
};

/// Action returned by the TLS handshake state machine step.
pub const Action = union(enum) {
    send_data: SendData,
    install_keys: InstallKeys,
    wait_for_data,
    complete,
    _continue,
};

pub const SendData = struct {
    level: EncryptionLevel,
    data: []const u8,
};

pub const QuicKeys = struct {
    key: [key_len]u8,
    iv: [iv_len]u8,
    hp: [hp_len]u8,
};

pub const InstallKeys = struct {
    level: EncryptionLevel,
    open: QuicKeys,
    seal: QuicKeys,
};

pub const psk_replay_fingerprint_len = Sha256.digest_length;

/// Fixed replay-filter snapshot for external persistence or worker
/// distribution. Entries keep oldest-to-newest eviction order.
pub const ServerPskReplayFilterSnapshot = struct {
    fingerprints: [64][psk_replay_fingerprint_len]u8 = undefined,
    len: usize = 0,

    pub fn entries(self: *const ServerPskReplayFilterSnapshot) []const [psk_replay_fingerprint_len]u8 {
        return self.fingerprints[0..@min(self.len, self.fingerprints.len)];
    }
};

/// Bounded server-side replay filter for TLS PSK ticket identities.
///
/// The filter stores SHA-256 fingerprints of accepted ticket identities. It is
/// intentionally local and bounded; callers that need cross-worker replay
/// rejection can export/import snapshots around the handshake.
pub const ServerPskReplayFilter = struct {
    fingerprints: [64][psk_replay_fingerprint_len]u8 = undefined,
    len: usize = 0,
    max_entries: usize = 64,

    pub fn init(max_entries: usize) ServerPskReplayFilter {
        return .{ .max_entries = @min(max_entries, 64) };
    }

    pub fn initWithSnapshot(max_entries: usize, snapshot: ServerPskReplayFilterSnapshot) ServerPskReplayFilter {
        var filter = ServerPskReplayFilter.init(max_entries);
        const snapshot_len = @min(snapshot.len, snapshot.fingerprints.len);
        const retained = @min(snapshot_len, filter.max_entries);
        const start = snapshot_len - retained;
        if (retained > 0) {
            @memcpy(filter.fingerprints[0..retained], snapshot.fingerprints[start..snapshot_len]);
        }
        filter.len = retained;
        return filter;
    }

    pub fn entryCount(self: *const ServerPskReplayFilter) usize {
        return self.len;
    }

    pub fn exportSnapshot(self: *const ServerPskReplayFilter) ServerPskReplayFilterSnapshot {
        var snapshot = ServerPskReplayFilterSnapshot{ .len = self.len };
        if (self.len > 0) {
            @memcpy(snapshot.fingerprints[0..self.len], self.fingerprints[0..self.len]);
        }
        return snapshot;
    }

    /// Record `identity` as consumed. Returns false when already consumed or
    /// when the filter is configured with zero capacity.
    pub fn consume(self: *ServerPskReplayFilter, identity: []const u8) bool {
        if (self.max_entries == 0) return false;
        var fingerprint: [psk_replay_fingerprint_len]u8 = undefined;
        Sha256.hash(identity, &fingerprint, .{});
        for (self.fingerprints[0..self.len]) |existing| {
            if (std.crypto.timing_safe.eql([psk_replay_fingerprint_len]u8, existing, fingerprint)) {
                return false;
            }
        }
        if (self.len == self.max_entries) {
            std.mem.copyForwards(
                [psk_replay_fingerprint_len]u8,
                self.fingerprints[0 .. self.max_entries - 1],
                self.fingerprints[1..self.max_entries],
            );
            self.fingerprints[self.max_entries - 1] = fingerprint;
        } else {
            self.fingerprints[self.len] = fingerprint;
            self.len += 1;
        }
        return true;
    }
};

/// Signature algorithm used by the server's CertificateVerify (matches the
/// private key in `TlsConfig.private_key_bytes`).
pub const PrivateKeyAlgorithm = enum {
    ecdsa_p256_sha256,
    ecdsa_p384_sha384,
    ed25519,
    /// PKCS#1 `RSAPrivateKey` DER signed with TLS 1.3 RSA-PSS-SHA256.
    rsa_pss_rsae_sha256,
};

/// Configuration for a TLS 1.3 handshake.
pub const TlsConfig = struct {
    alpn: []const []const u8 = &.{},
    server_name: ?[]const u8 = null,
    cert_chain_der: []const []const u8 = &.{},
    /// Raw private key: 32-byte P-256 scalar, 48-byte P-384 scalar, 32-byte
    /// Ed25519 seed, or a PKCS#1 `RSAPrivateKey` DER for RSA-PSS-SHA256.
    private_key_bytes: ?[]const u8 = null,
    private_key_algorithm: PrivateKeyAlgorithm = .ecdsa_p256_sha256,
    skip_cert_verify: bool = true,
    /// Offer TLS_CHACHA20_POLY1305_SHA256 (client) or prefer it (server).
    prefer_chacha20: bool = false,
    /// Optional wall-clock seconds since epoch for certificate validity-period
    /// checks. When null, validity is not checked.
    now_sec: ?i64 = null,
    /// Optional CA bundle for chain-to-trust-anchor verification. Requires
    /// `now_sec` to be set as well.
    ca_bundle: ?*const Certificate.Bundle = null,
    /// Require a client Certificate, CertificateVerify, and Finished after the
    /// server Finished. `client_ca_bundle` and `now_sec` must be supplied
    /// whenever this is enabled.
    require_client_auth: bool = false,
    /// Trust anchors used by a server when validating a required client
    /// certificate chain. This is intentionally separate from `ca_bundle`,
    /// which is used by clients to validate servers.
    client_ca_bundle: ?*const Certificate.Bundle = null,
    /// DER-encoded X.501 Name values for the `certificate_authorities`
    /// CertificateRequest extension. They are selection hints for the client;
    /// actual trust enforcement always uses `client_ca_bundle`.
    client_ca_subjects: []const []const u8 = &.{},
    /// Client certificate chain and signing key used after a server sends a
    /// CertificateRequest. They are ignored for a normal one-way handshake.
    client_cert_chain_der: []const []const u8 = &.{},
    client_private_key_bytes: ?[]const u8 = null,
    client_private_key_algorithm: PrivateKeyAlgorithm = .ecdsa_p256_sha256,
    /// Optional shared replay filter for accepting PSK identities only once.
    server_psk_replay_filter: ?*ServerPskReplayFilter = null,
};

/// TLS handshake error set.
pub const HandshakeError = error{
    UnexpectedMessage,
    DecodeError,
    BadCertificate,
    BadCertificateVerify,
    BadFinished,
    InternalError,
    KeyScheduleError,
    NoKeyShare,
    UnsupportedVersion,
    NoApplicationProtocol,
    MissingExtension,
    UnrecognizedName,
    UnsupportedSignatureAlgorithm,
    UnsupportedPskKeyExchangeMode,
};

// ─── CertificateVerify signature verification ───────────────────────

/// Verify a TLS 1.3 CertificateVerify signature against a public key
/// (RFC 8446 §4.4.3). `signed_content` is the already-assembled buffer of
/// 64 space bytes + "TLS 1.3, server CertificateVerify" + 0x00 + transcript
/// hash. The signature scheme must match the certificate's public-key
/// algorithm category; a mismatch is rejected as `BadCertificateVerify`.
fn verifyCertificateVerifySignature(
    pub_key: []const u8,
    pub_key_algo: Certificate.AlgorithmCategory,
    scheme: u16,
    sig: []const u8,
    signed_content: []const u8,
) HandshakeError!void {
    const s: SignatureScheme = @fromBackingInt(@intCast(scheme));
    switch (s) {
        .ecdsa_secp256r1_sha256 => {
            if (pub_key_algo != .X9_62_id_ecPublicKey) return error.BadCertificateVerify;
            const esig = EcdsaP256Sha256.Signature.fromDer(sig) catch return error.BadCertificateVerify;
            const pk = EcdsaP256Sha256.PublicKey.fromSec1(pub_key) catch return error.BadCertificateVerify;
            esig.verify(signed_content, pk) catch return error.BadCertificateVerify;
        },
        .ecdsa_secp384r1_sha384 => {
            if (pub_key_algo != .X9_62_id_ecPublicKey) return error.BadCertificateVerify;
            const esig = EcdsaP384Sha384.Signature.fromDer(sig) catch return error.BadCertificateVerify;
            const pk = EcdsaP384Sha384.PublicKey.fromSec1(pub_key) catch return error.BadCertificateVerify;
            esig.verify(signed_content, pk) catch return error.BadCertificateVerify;
        },
        .ed25519 => {
            if (pub_key_algo != .curveEd25519) return error.BadCertificateVerify;
            if (sig.len != Ed25519.Signature.encoded_length) return error.BadCertificateVerify;
            if (pub_key.len != Ed25519.PublicKey.encoded_length) return error.BadCertificateVerify;
            const esig = Ed25519.Signature.fromBytes(sig[0..Ed25519.Signature.encoded_length].*);
            const pk = Ed25519.PublicKey.fromBytes(pub_key[0..Ed25519.PublicKey.encoded_length].*) catch return error.BadCertificateVerify;
            esig.verify(signed_content, pk) catch return error.BadCertificateVerify;
        },
        .rsa_pss_rsae_sha256 => {
            if (pub_key_algo != .rsaEncryption) return error.BadCertificateVerify;
            verifyRsaPss(Sha256, pub_key, sig, signed_content) catch return error.BadCertificateVerify;
        },
        .rsa_pss_rsae_sha384 => {
            if (pub_key_algo != .rsaEncryption) return error.BadCertificateVerify;
            verifyRsaPss(Sha384, pub_key, sig, signed_content) catch return error.BadCertificateVerify;
        },
        .rsa_pss_rsae_sha512 => {
            if (pub_key_algo != .rsaEncryption) return error.BadCertificateVerify;
            verifyRsaPss(Sha512, pub_key, sig, signed_content) catch return error.BadCertificateVerify;
        },
        else => return error.BadCertificateVerify,
    }
}

/// Verify an RSA-PSS-SHA256 signature (RFC 8017) over `msg` with a DER-encoded
/// RSA public key. The modulus length must be one of the supported TLS sizes.
fn verifyRsaPss(comptime Hash: type, pub_key_der: []const u8, sig: []const u8, msg: []const u8) HandshakeError!void {
    const rsa = Certificate.rsa;
    const comp = rsa.PublicKey.parseDer(pub_key_der) catch return error.BadCertificateVerify;
    switch (comp.modulus.len) {
        inline 128, 256, 384, 512 => |ml| {
            if (sig.len != ml) return error.BadCertificateVerify;
            const key = rsa.PublicKey.fromBytes(comp.exponent, comp.modulus) catch return error.BadCertificateVerify;
            const s = rsa.PSSSignature.fromBytes(ml, sig[0..ml]);
            rsa.PSSSignature.verify(ml, &s, msg, key, Hash) catch return error.BadCertificateVerify;
        },
        else => return error.BadCertificateVerify,
    }
}

/// Fill `buf` with cryptographically secure random bytes from the OS.
pub fn secureRandomBytes(buf: []u8) void {
    switch (builtin.os.tag) {
        .macos,
        .ios,
        .maccatalyst,
        .tvos,
        .watchos,
        .visionos,
        .freebsd,
        .netbsd,
        .openbsd,
        .dragonfly,
        .illumos,
        .serenity,
        => std.c.arc4random_buf(buf.ptr, buf.len),
        .linux => secureRandomBytesLinux(buf),
        .windows => secureRandomBytesWindows(buf),
        else => @compileError("secureRandomBytes: unsupported OS"),
    }
}

fn secureRandomBytesWindows(buf: []u8) void {
    const bcrypt = struct {
        extern "bcrypt" fn BCryptGenRandom(
            algorithm: ?*anyopaque,
            buffer: [*]u8,
            length: u32,
            flags: u32,
        ) callconv(.winapi) std.os.windows.NTSTATUS;

        const BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002;
    };

    var remaining = buf;
    while (remaining.len > 0) {
        const len: u32 = @intCast(@min(remaining.len, std.math.maxInt(u32)));
        if (bcrypt.BCryptGenRandom(null, remaining.ptr, len, bcrypt.BCRYPT_USE_SYSTEM_PREFERRED_RNG) != .SUCCESS) {
            @panic("secureRandomBytes: Windows BCryptGenRandom failed");
        }
        remaining = remaining[len..];
    }
}

fn secureRandomBytesLinux(buf: []u8) void {
    var filled: usize = 0;
    while (filled < buf.len) {
        const rc = std.os.linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) @panic("secureRandomBytes: Linux getrandom returned no bytes");
                filled += n;
            },
            .INTR, .AGAIN => continue,
            else => @panic("secureRandomBytes: Linux getrandom failed"),
        }
    }
}

fn generateP256KeyPair(secret: *[32]u8) [65]u8 {
    secureRandomBytes(secret);
    const pub_point = P256.basePoint.mulPublic(secret.*, .big) catch blk: {
        secureRandomBytes(secret);
        break :blk P256.basePoint.mulPublic(secret.*, .big) catch unreachable;
    };
    return pub_point.toUncompressedSec1();
}

fn generateX25519KeyPair(secret: *[32]u8) [32]u8 {
    secureRandomBytes(secret);
    return X25519.recoverPublicKey(secret.*);
}

fn expandLabel(
    secret: [secret_len]u8,
    label: []const u8,
    context: []const u8,
    comptime len: usize,
) [len]u8 {
    return std.crypto.tls.hkdfExpandLabel(HkdfSha256, secret, label, context, len);
}

fn readU16(buf: []const u8) u16 {
    return std.mem.readInt(u16, buf[0..2], .big);
}

fn readU32(buf: []const u8) u32 {
    return std.mem.readInt(u32, buf[0..4], .big);
}

/// Parsed NewSessionTicket handshake message (RFC 8446 §4.6.1).
pub const NewSessionTicket = struct {
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: []const u8,
    ticket: []const u8,
    allows_quic_0rtt: bool,
};

/// Parse a NewSessionTicket handshake message (RFC 8446 §4.6.1). The
/// `ticket_nonce` feeds `KeySchedule.derivePskFromTicket` to produce the
/// resumption PSK. Slices reference `msg` and remain valid while it does.
pub fn parseNewSessionTicket(msg: []const u8) HandshakeError!NewSessionTicket {
    if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.new_session_ticket)) return error.UnexpectedMessage;
    const body_len = (@as(usize, msg[1]) << 16) |
        (@as(usize, msg[2]) << 8) |
        @as(usize, msg[3]);
    if (body_len != msg.len - 4) return error.DecodeError;

    var pos: usize = 4;
    if (pos + 4 > msg.len) return error.DecodeError;
    const ticket_lifetime = readU32(msg[pos..]);
    pos += 4;
    if (pos + 4 > msg.len) return error.DecodeError;
    const ticket_age_add = readU32(msg[pos..]);
    pos += 4;
    if (pos + 1 > msg.len) return error.DecodeError;
    const nonce_len = msg[pos];
    pos += 1;
    if (pos + nonce_len > msg.len) return error.DecodeError;
    const ticket_nonce = msg[pos .. pos + nonce_len];
    pos += nonce_len;
    if (pos + 2 > msg.len) return error.DecodeError;
    const ticket_len = readU16(msg[pos..]);
    pos += 2;
    if (ticket_len == 0) return error.DecodeError;
    if (pos + ticket_len > msg.len) return error.DecodeError;
    const ticket = msg[pos .. pos + ticket_len];
    pos += ticket_len;
    if (pos + 2 > msg.len) return error.DecodeError;
    const extensions_len = readU16(msg[pos..]);
    pos += 2;
    if (pos + extensions_len != msg.len) return error.DecodeError;
    const allows_quic_0rtt = try parseNewSessionTicketExtensions(msg[pos .. pos + extensions_len]);
    return .{
        .ticket_lifetime = ticket_lifetime,
        .ticket_age_add = ticket_age_add,
        .ticket_nonce = ticket_nonce,
        .ticket = ticket,
        .allows_quic_0rtt = allows_quic_0rtt,
    };
}

fn parseNewSessionTicketExtensions(extensions: []const u8) HandshakeError!bool {
    var pos: usize = 0;
    var saw_early_data = false;
    while (pos < extensions.len) {
        if (pos + 4 > extensions.len) return error.DecodeError;
        const header_offset = pos;
        const ext_type = readU16(extensions[pos..]);
        pos += 2;
        const ext_len = readU16(extensions[pos..]);
        pos += 2;
        if (pos + ext_len > extensions.len) return error.DecodeError;
        const ext_data = extensions[pos .. pos + ext_len];
        pos += ext_len;
        if (extensionTypeSeenBefore(extensions, header_offset, ext_type)) return error.DecodeError;

        if (ext_type == @backingInt(ExtType.early_data)) {
            if (saw_early_data) return error.DecodeError;
            saw_early_data = true;
            if (ext_data.len != 4) return error.DecodeError;
            if (readU32(ext_data) != 0xffffffff) return error.DecodeError;
        }
    }
    return saw_early_data;
}

// ─── Tests ──────────────────────────────────────────────────────────

test "KeySchedule init is deterministic and differs from PSK" {
    const ks = KeySchedule.init();
    const ks2 = KeySchedule.init();
    try std.testing.expectEqualSlices(u8, &ks.early_secret, &ks2.early_secret);

    const psk = @as([secret_len]u8, @splat(0xab));
    const ks_psk = KeySchedule.initWithPsk(psk);
    try std.testing.expect(!std.mem.eql(u8, &ks.early_secret, &ks_psk.early_secret));
}

test "KeySchedule deriveQuicKeys produces correct lengths" {
    const traffic_secret = @as([secret_len]u8, @splat(0xab));
    const keys = KeySchedule.deriveQuicKeys(traffic_secret);
    try std.testing.expectEqual(key_len, keys.key.len);
    try std.testing.expectEqual(iv_len, keys.iv.len);
    try std.testing.expectEqual(hp_len, keys.hp.len);
}

test "KeySchedule deriveQuicKeys is deterministic" {
    const traffic_secret = @as([secret_len]u8, @splat(0xcd));
    const keys1 = KeySchedule.deriveQuicKeys(traffic_secret);
    const keys2 = KeySchedule.deriveQuicKeys(traffic_secret);
    try std.testing.expectEqualSlices(u8, &keys1.key, &keys2.key);
    try std.testing.expectEqualSlices(u8, &keys1.iv, &keys2.iv);
    try std.testing.expectEqualSlices(u8, &keys1.hp, &keys2.hp);
}

test "KeySchedule deriveQuicKeys differs for different secrets" {
    const secret_a = @as([secret_len]u8, @splat(0x01));
    const secret_b = @as([secret_len]u8, @splat(0x02));
    const keys_a = KeySchedule.deriveQuicKeys(secret_a);
    const keys_b = KeySchedule.deriveQuicKeys(secret_b);
    try std.testing.expect(!std.mem.eql(u8, &keys_a.key, &keys_b.key));
    try std.testing.expect(!std.mem.eql(u8, &keys_a.iv, &keys_b.iv));
}

test "KeySchedule computeFinishedVerifyData produces 32 bytes" {
    const base_key = @as([secret_len]u8, @splat(0xef));
    const transcript = @as([32]u8, @splat(0x12));
    const verify_data = KeySchedule.computeFinishedVerifyData(base_key, transcript);
    try std.testing.expectEqual(@as(usize, 32), verify_data.len);
}

test "KeySchedule deriveResumptionMasterSecret is deterministic and distinct" {
    var ks = KeySchedule.init();
    const shared_secret = @as([32]u8, @splat(0x01));
    const transcript = @as([32]u8, @splat(0x02));
    ks.deriveHandshakeSecrets(&shared_secret, transcript);
    ks.deriveAppSecrets(transcript);
    const rms1 = ks.deriveResumptionMasterSecret(transcript);
    const rms2 = ks.deriveResumptionMasterSecret(transcript);
    try std.testing.expectEqual(@as(usize, secret_len), rms1.len);
    try std.testing.expectEqualSlices(u8, &rms1, &rms2);
    // Resumption master secret must differ from the app traffic secrets.
    try std.testing.expect(!std.mem.eql(u8, &rms1, &ks.client_app_traffic_secret));
    try std.testing.expect(!std.mem.eql(u8, &rms1, &ks.server_app_traffic_secret));
}

test "KeySchedule derivePskFromTicket is deterministic and nonce-dependent" {
    var ks = KeySchedule.init();
    const shared_secret = @as([32]u8, @splat(0x01));
    const transcript = @as([32]u8, @splat(0x02));
    ks.deriveHandshakeSecrets(&shared_secret, transcript);
    ks.deriveAppSecrets(transcript);
    const rms = ks.deriveResumptionMasterSecret(transcript);
    const nonce_a = @as([16]u8, @splat(0x03));
    const nonce_b = @as([16]u8, @splat(0x04));
    const psk_a1 = KeySchedule.derivePskFromTicket(rms, &nonce_a);
    const psk_a2 = KeySchedule.derivePskFromTicket(rms, &nonce_a);
    const psk_b = KeySchedule.derivePskFromTicket(rms, &nonce_b);
    try std.testing.expectEqual(@as(usize, secret_len), psk_a1.len);
    try std.testing.expectEqualSlices(u8, &psk_a1, &psk_a2);
    // Different ticket nonces yield different PSKs.
    try std.testing.expect(!std.mem.eql(u8, &psk_a1, &psk_b));
    // PSK differs from the resumption master secret.
    try std.testing.expect(!std.mem.eql(u8, &psk_a1, &rms));
}

test "parseNewSessionTicket parses fields" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x13, // type=new_session_ticket, length=19
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket=0xccddeeff
        0x00, 0x00, // extensions_len=0
    };
    const nst = try parseNewSessionTicket(&msg);
    try std.testing.expectEqual(@as(u32, 3600), nst.ticket_lifetime);
    try std.testing.expectEqual(@as(u32, 1), nst.ticket_age_add);
    try std.testing.expectEqual(@as(usize, 2), nst.ticket_nonce.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb }, nst.ticket_nonce);
    try std.testing.expectEqual(@as(usize, 4), nst.ticket.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xcc, 0xdd, 0xee, 0xff }, nst.ticket);
    try std.testing.expect(!nst.allows_quic_0rtt);
}

test "parseNewSessionTicket accepts QUIC early_data sentinel" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x1b, // type=new_session_ticket, length=27
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x08, // extensions_len=8
        0x00, 0x2a, 0x00, 0x04, // early_data extension
        0xff, 0xff, 0xff, 0xff, // QUIC 0-RTT sentinel
    };
    const nst = try parseNewSessionTicket(&msg);
    try std.testing.expect(nst.allows_quic_0rtt);
}

test "parseNewSessionTicket rejects invalid QUIC early_data values" {
    const wrong_value = [_]u8{
        0x04, 0x00, 0x00, 0x1b,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x08, 0x00,
        0x2a, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x01,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&wrong_value));

    const wrong_length = [_]u8{
        0x04, 0x00, 0x00, 0x17,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x04, 0x00,
        0x2a, 0x00, 0x00,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&wrong_length));
}

test "parseNewSessionTicket rejects duplicate unknown extensions" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x1b, // type=new_session_ticket, length=27
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x08, // extensions_len=8
        0xaa, 0xaa, 0x00, 0x00, // unknown extension
        0xaa, 0xaa, 0x00, 0x00, // duplicate unknown extension
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&msg));
}

test "parseNewSessionTicket rejects duplicate early_data extensions" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x23, // type=new_session_ticket, length=35
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x10, // extensions_len=16
        0x00, 0x2a, 0x00, 0x04, // early_data extension
        0xff, 0xff, 0xff, 0xff, // QUIC 0-RTT sentinel
        0x00, 0x2a, 0x00, 0x04, // duplicate early_data extension
        0xff, 0xff, 0xff, 0xff,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&msg));
}

test "parseNewSessionTicket rejects wrong type and truncation" {
    const wrong_type = [_]u8{ 0x01, 0x00, 0x00, 0x00 };
    try std.testing.expectError(error.UnexpectedMessage, parseNewSessionTicket(&wrong_type));
    const truncated = [_]u8{ 0x04, 0x00, 0x00, 0x00, 0x00 };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&truncated));
}

test "parseNewSessionTicket rejects invalid vector boundaries" {
    const missing_extensions = [_]u8{
        0x04, 0x00, 0x00, 0x11,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&missing_extensions));

    const trailing_after_extensions = [_]u8{
        0x04, 0x00, 0x00, 0x14,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00, 0x00,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&trailing_after_extensions));

    const header_length_mismatch = [_]u8{
        0x04, 0x00, 0x00, 0x12,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&header_length_mismatch));

    const empty_ticket = [_]u8{
        0x04, 0x00, 0x00, 0x0d,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x00,
    };
    try std.testing.expectError(error.DecodeError, parseNewSessionTicket(&empty_ticket));
}

test "Tls13Handshake clientProcessNewSessionTicket derives and stores PSK" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    // Drive the key schedule to application secrets and mark connected so
    // the post-handshake path is reachable.
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13, // type=new_session_ticket, length=19
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x00, // extensions_len=0
    };
    try hs.clientProcessNewSessionTicket(&nst_msg);
    try std.testing.expect(hs.resumption_psk != null);
}

test "Tls13Handshake clientProcessNewSessionTicket requires application secrets" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13, // type=new_session_ticket, length=19
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x00, // extensions_len=0
    };

    try std.testing.expectError(error.UnexpectedMessage, hs.clientProcessNewSessionTicket(&nst_msg));
    try std.testing.expect(hs.resumption_psk == null);
    try std.testing.expectEqual(@as(usize, 0), hs.session_ticket_len);
    try std.testing.expectEqual(@as(u32, 0), hs.session_ticket_age_add);
    try std.testing.expect(!hs.session_ticket_allows_early_data);
}

test "Tls13Handshake clientProcessNewSessionTicket ignores zero-lifetime tickets" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13,
        0x00, 0x00, 0x00, 0x00, // ticket_lifetime=0: discard immediately
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try hs.clientProcessNewSessionTicket(&nst_msg);
    try std.testing.expect(hs.resumption_psk == null);
    try std.testing.expectEqual(@as(usize, 0), hs.session_ticket_len);
}

test "Tls13Handshake clientProcessNewSessionTicket clears matching zero-lifetime ticket" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const valid_nst = [_]u8{
        0x04, 0x00, 0x00, 0x13,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try hs.clientProcessNewSessionTicket(&valid_nst);
    try std.testing.expect(hs.resumption_psk != null);
    try std.testing.expectEqual(@as(usize, 4), hs.session_ticket_len);

    const revoke_same_ticket = [_]u8{
        0x04, 0x00, 0x00, 0x13,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try hs.clientProcessNewSessionTicket(&revoke_same_ticket);
    try std.testing.expect(hs.resumption_psk == null);
    try std.testing.expectEqual(@as(usize, 0), hs.session_ticket_len);
    try std.testing.expectEqual(@as(u32, 0), hs.session_ticket_age_add);
    try std.testing.expect(!hs.session_ticket_allows_early_data);
}

test "Tls13Handshake clientProcessNewSessionTicket ignores excessive-lifetime tickets" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13,
        0x00, 0x09, 0x3a, 0x81, // ticket_lifetime=604801: over seven days
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try hs.clientProcessNewSessionTicket(&nst_msg);
    try std.testing.expect(hs.resumption_psk == null);
    try std.testing.expectEqual(@as(usize, 0), hs.session_ticket_len);
}

test "Tls13Handshake clientProcessPostHandshake drains NewSessionTicket from input buffer" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13, // type=new_session_ticket, length=19
        0x00, 0x00, 0x0e, 0x10, // ticket_lifetime=3600
        0x00, 0x00, 0x00, 0x01, // ticket_age_add=1
        0x02, 0xaa, 0xbb, // nonce_len=2, nonce=0xaabb
        0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff, // ticket_len=4, ticket
        0x00, 0x00, // extensions_len=0
    };
    hs.provideData(&nst_msg);
    try std.testing.expect(hs.resumption_psk == null);
    try hs.clientProcessPostHandshake();
    try std.testing.expect(hs.resumption_psk != null);
}

test "Tls13Handshake clientProcessPostHandshake rejects unsupported messages" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const certificate_msg = [_]u8{
        @backingInt(HandshakeType.certificate),
        0x00,
        0x00,
        0x00,
    };
    hs.provideData(&certificate_msg);
    try std.testing.expectError(error.UnexpectedMessage, hs.clientProcessPostHandshake());
}

test "Tls13Handshake clientProcessPostHandshake rejects overflowed input" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    hs.state = .connected;
    var oversized: [16385]u8 = undefined;
    @memset(&oversized, 0);

    hs.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, hs.clientProcessPostHandshake());
}

test "Tls13Handshake provideData rejects overflow without partial copy" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    hs.state = .connected;
    hs.in_len = hs.in_buf.len;
    hs.in_offset = 1;
    @memset(&hs.in_buf, 0xcc);

    const overflow = [_]u8{ 0xaa, 0xbb };
    hs.provideData(&overflow);

    try std.testing.expect(hs.input_overflow);
    try std.testing.expectEqual(hs.in_buf.len - 1, hs.in_len);
    try std.testing.expectEqual(@as(usize, 0), hs.in_offset);
    try std.testing.expectEqual(@as(u8, 0xcc), hs.in_buf[hs.in_buf.len - 1]);
    try std.testing.expectError(error.DecodeError, hs.clientProcessPostHandshake());
}

fn fillOversizedHandshakeMessage(buf: []u8, handshake_type: HandshakeType) void {
    @memset(buf, 0);
    buf[0] = @backingInt(handshake_type);
    // Body length 0x004000 makes the full handshake message 16388 bytes,
    // which cannot fit in this implementation's fixed 16 KiB input buffer.
    buf[1] = 0x00;
    buf[2] = 0x40;
    buf[3] = 0x00;
}

test "Tls13Handshake clientProcessPostHandshake rejects oversized TLS handshake message length" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    hs.state = .connected;
    var oversized: [16384]u8 = undefined;
    fillOversizedHandshakeMessage(&oversized, .new_session_ticket);

    hs.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, hs.clientProcessPostHandshake());
}

test "resumption PSK round-trips through initWithPsk" {
    var ks = KeySchedule.init();
    const shared_secret = @as([32]u8, @splat(0x01));
    const transcript = @as([32]u8, @splat(0x02));
    ks.deriveHandshakeSecrets(&shared_secret, transcript);
    ks.deriveAppSecrets(transcript);
    const rms = ks.deriveResumptionMasterSecret(transcript);
    const nonce = @as([16]u8, @splat(0x03));
    const psk = KeySchedule.derivePskFromTicket(rms, &nonce);

    // A resumed session seeds the key schedule with the PSK.
    const resumed = KeySchedule.initWithPsk(psk);
    const zeros = @as([secret_len]u8, @splat(0));
    const expected_early = HkdfSha256.extract(&zeros, &psk);
    try std.testing.expectEqualSlices(u8, &expected_early, &resumed.early_secret);
    // The resumed early secret must differ from a fresh (no-PSK) early secret.
    const fresh = KeySchedule.init();
    try std.testing.expect(!std.mem.eql(u8, &resumed.early_secret, &fresh.early_secret));
}

test "KeySchedule deriveEarlyTrafficSecret is deterministic and PSK-dependent" {
    const psk = @as([secret_len]u8, @splat(0xab));
    const ks = KeySchedule.initWithPsk(psk);
    const transcript = @as([32]u8, @splat(0x02));
    const early1 = ks.deriveEarlyTrafficSecret(transcript);
    const early2 = ks.deriveEarlyTrafficSecret(transcript);
    try std.testing.expectEqualSlices(u8, &early1, &early2);
    // Different PSK yields a different early traffic secret.
    const psk2 = @as([secret_len]u8, @splat(0xcd));
    const ks2 = KeySchedule.initWithPsk(psk2);
    const early3 = ks2.deriveEarlyTrafficSecret(transcript);
    try std.testing.expect(!std.mem.eql(u8, &early1, &early3));
}

test "Tls13Handshake initClientWithPsk seeds PSK and sets has_psk" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const hs = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    try std.testing.expect(hs.has_psk);
    // early_secret = HKDF-Extract(0, psk)
    const zeros = @as([secret_len]u8, @splat(0));
    const expected_early = HkdfSha256.extract(&zeros, &psk);
    try std.testing.expectEqualSlices(u8, &expected_early, &hs.key_schedule.early_secret);
    // has_psk is false for a regular initClient.
    const hs2 = Tls13Handshake.initClient(.{ .alpn = &alpn, .server_name = "example.com" }, &tp);
    try std.testing.expect(!hs2.has_psk);
}

test "KeySchedule deriveBinderKey is deterministic and PSK-dependent" {
    const psk = @as([secret_len]u8, @splat(0xab));
    const ks = KeySchedule.initWithPsk(psk);
    const binder1 = ks.deriveBinderKey();
    const binder2 = ks.deriveBinderKey();
    try std.testing.expectEqualSlices(u8, &binder1, &binder2);
    // Different PSK yields a different binder key.
    const psk2 = @as([secret_len]u8, @splat(0xcd));
    const ks2 = KeySchedule.initWithPsk(psk2);
    const binder3 = ks2.deriveBinderKey();
    try std.testing.expect(!std.mem.eql(u8, &binder1, &binder3));
    // Binder key differs from the early traffic secret.
    const transcript = @as([32]u8, @splat(0x02));
    const early = ks.deriveEarlyTrafficSecret(transcript);
    try std.testing.expect(!std.mem.eql(u8, &binder1, &early));
}

test "Tls13Handshake clientProcessNewSessionTicket stores session ticket" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x13,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x00,
    };
    try hs.clientProcessNewSessionTicket(&nst_msg);
    try std.testing.expectEqual(@as(usize, 4), hs.session_ticket_len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xcc, 0xdd, 0xee, 0xff }, hs.session_ticket[0..4]);
    try std.testing.expectEqual(@as(u32, 1), hs.session_ticket_age_add);
    try std.testing.expect(!hs.session_ticket_allows_early_data);
}

test "Tls13Handshake clientProcessNewSessionTicket records QUIC 0-RTT permission" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const nst_msg = [_]u8{
        0x04, 0x00, 0x00, 0x1b,
        0x00, 0x00, 0x0e, 0x10,
        0x00, 0x00, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0x00,
        0x04, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x08, 0x00,
        0x2a, 0x00, 0x04, 0xff,
        0xff, 0xff, 0xff,
    };
    try hs.clientProcessNewSessionTicket(&nst_msg);
    try std.testing.expect(hs.session_ticket_allows_early_data);
}

test "Tls13Handshake clientProcessNewSessionTicket rejects oversized session ticket" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const shared_secret = @as([32]u8, @splat(0x01));
    hs.key_schedule.deriveHandshakeSecrets(&shared_secret, hs.transcript.current());
    hs.key_schedule.deriveAppSecrets(hs.transcript.current());
    hs.state = .connected;

    const oversized_ticket_len = 4097;
    const body_len = 4 + 4 + 1 + 2 + oversized_ticket_len + 2;
    var nst_msg: [4 + body_len]u8 = undefined;
    nst_msg[0] = @backingInt(HandshakeType.new_session_ticket);
    nst_msg[1] = @intCast((body_len >> 16) & 0xff);
    nst_msg[2] = @intCast((body_len >> 8) & 0xff);
    nst_msg[3] = @intCast(body_len & 0xff);
    var pos: usize = 4;
    writeU32(nst_msg[pos..], 3600);
    pos += 4;
    writeU32(nst_msg[pos..], 1);
    pos += 4;
    nst_msg[pos] = 0;
    pos += 1;
    writeU16(nst_msg[pos..], oversized_ticket_len);
    pos += 2;
    @memset(nst_msg[pos..][0..oversized_ticket_len], 0xcc);
    pos += oversized_ticket_len;
    writeU16(nst_msg[pos..], 0);
    pos += 2;
    try std.testing.expectEqual(nst_msg.len, pos);

    try std.testing.expectError(error.DecodeError, hs.clientProcessNewSessionTicket(&nst_msg));
}

test "Tls13Handshake serverBuildNewSessionTicket requires server connected state" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    try std.testing.expectError(error.UnexpectedMessage, server.serverBuildNewSessionTicket());

    var client = Tls13Handshake.initClient(.{}, &[_]u8{});
    client.state = .connected;
    try std.testing.expectError(error.UnexpectedMessage, client.serverBuildNewSessionTicket());
}

test "Tls13Handshake serverBuildNewSessionTicket requires application secrets" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.state = .connected;

    try std.testing.expectError(error.UnexpectedMessage, server.serverBuildNewSessionTicket());
    try std.testing.expect(!server.nst_sent);
    try std.testing.expectEqual(@as(usize, 0), server.out_len);
}

test "Tls13Handshake serverBuildNewSessionTicket emits ticket age add" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const shared_secret = @as([32]u8, @splat(0x01));
    server.key_schedule.deriveHandshakeSecrets(&shared_secret, server.transcript.current());
    server.key_schedule.deriveAppSecrets(server.transcript.current());
    server.state = .connected;

    const action = try server.serverBuildNewSessionTicket();
    const nst = try parseNewSessionTicket(action.send_data.data);

    try std.testing.expect(nst.ticket_age_add != 0);
    try std.testing.expectEqual(@as(u32, 3600), nst.ticket_lifetime);
    try std.testing.expect(nst.allows_quic_0rtt);
}

test "Tls13Handshake serverBuildNewSessionTicket rejects duplicate emission" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const shared_secret = @as([32]u8, @splat(0x01));
    server.key_schedule.deriveHandshakeSecrets(&shared_secret, server.transcript.current());
    server.key_schedule.deriveAppSecrets(server.transcript.current());
    server.state = .connected;

    const action = try server.serverBuildNewSessionTicket();
    const first_out_len = server.out_len;
    try std.testing.expectEqual(EncryptionLevel.application, action.send_data.level);
    try std.testing.expect(server.nst_sent);

    try std.testing.expectError(error.UnexpectedMessage, server.serverBuildNewSessionTicket());
    try std.testing.expect(server.nst_sent);
    try std.testing.expectEqual(first_out_len, server.out_len);
    try std.testing.expectEqual(HandshakeState.connected, server.state);
}

test "PSK binder computes via computeFinishedVerifyData over binder key" {
    const psk = @as([secret_len]u8, @splat(0xab));
    const ks = KeySchedule.initWithPsk(psk);
    const binder_key = ks.deriveBinderKey();
    const transcript = @as([32]u8, @splat(0x02));
    const binder = KeySchedule.computeFinishedVerifyData(binder_key, transcript);
    try std.testing.expectEqual(@as(usize, 32), binder.len);
    // Deterministic.
    const binder2 = KeySchedule.computeFinishedVerifyData(binder_key, transcript);
    try std.testing.expectEqualSlices(u8, &binder, &binder2);
    // Different transcript yields a different binder.
    const transcript2 = @as([32]u8, @splat(0x03));
    const binder3 = KeySchedule.computeFinishedVerifyData(binder_key, transcript2);
    try std.testing.expect(!std.mem.eql(u8, &binder, &binder3));
}

test "Tls13Handshake ClientHello includes pre_shared_key when has_psk" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    // Provide a session ticket so pre_shared_key is emitted.
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(hs.session_ticket[0..ticket.len], &ticket);
    hs.session_ticket_len = ticket.len;
    hs.session_ticket_allows_early_data = true;

    const action = try hs.step();
    try std.testing.expect(action == .send_data);
    const data = action.send_data.data;
    // ClientHello type
    try std.testing.expectEqual(@as(u8, 1), data[0]);
    // Find pre_shared_key extension (0x0029) in the data.
    var found_psk = false;
    var i: usize = 0;
    while (i + 4 < data.len) : (i += 1) {
        if (data[i] == 0x00 and data[i + 1] == 0x29) {
            found_psk = true;
            break;
        }
    }
    try std.testing.expect(found_psk);
    // early_data extension (0x002A) must also be present (empty, signals 0-RTT).
    var found_early_data = false;
    i = 0;
    while (i + 4 < data.len) : (i += 1) {
        if (data[i] == 0x00 and data[i + 1] == 0x2A) {
            found_early_data = true;
            break;
        }
    }
    try std.testing.expect(found_early_data);
}

test "Tls13Handshake ClientHello resumes without early_data when ticket disallows it" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(hs.session_ticket[0..ticket.len], &ticket);
    hs.session_ticket_len = ticket.len;

    const action = try hs.step();
    const hello = action.send_data.data;

    _ = try clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key));
    try std.testing.expectError(error.TestUnexpectedResult, clientHelloExtension(hello, @backingInt(ExtType.early_data)));
}

test "Tls13Handshake ClientHello uses stored ticket_age_add" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(hs.session_ticket[0..ticket.len], &ticket);
    hs.session_ticket_len = ticket.len;
    hs.session_ticket_age_add = 0x01020304;

    const action = try hs.step();
    const hello = action.send_data.data;
    const ext = try clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key));
    var pos = ext.body_offset;
    const identities_len = readU16(hello[pos..]);
    pos += 2;
    const identities_end = pos + identities_len;
    const identity_len = readU16(hello[pos..]);
    pos += 2 + identity_len;

    try std.testing.expect(pos + 4 <= identities_end);
    try std.testing.expectEqual(@as(u32, 0x01020304), readU32(hello[pos..]));
}

test "Tls13Handshake ClientHello omits early_data without session ticket" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);

    const action = try hs.step();
    const hello = action.send_data.data;

    try std.testing.expectError(error.TestUnexpectedResult, clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key)));
    try std.testing.expectError(error.TestUnexpectedResult, clientHelloExtension(hello, @backingInt(ExtType.early_data)));
}

test "Tls13Handshake client rejects ClientHello PSK output overflow" {
    var long_name: [12250]u8 = undefined;
    @memset(&long_name, 'a');
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{
        .server_name = &long_name,
    }, &[_]u8{}, psk);
    @memset(&hs.session_ticket, 0xcc);
    hs.session_ticket_len = hs.session_ticket.len;

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake server parses client pre_shared_key and early_data extensions" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_age_add = 0x01020304;
    client.session_ticket_allows_early_data = true;

    // Build the ClientHello (with pre_shared_key + early_data).
    const action = try client.step();
    try std.testing.expect(action == .send_data);
    const client_hello = action.send_data.data;

    // Server receives the ClientHello and parses its extensions.
    var server = Tls13Handshake.initServer(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&[_]u8{ 0x30, 0x03, 0x01 }},
        .private_key_bytes = &(@as([32]u8, @splat(0x55))),
        .private_key_algorithm = .ed25519,
    }, &tp);
    server.provideData(client_hello);
    _ = try server.step();

    // Server recorded the 0-RTT offer and parsed the first identity + binder.
    try std.testing.expect(server.peer_offered_psk);
    try std.testing.expect(server.peer_offered_early_data);
    try std.testing.expectEqual(@as(usize, ticket.len), server.peer_psk_identity_len);
    try std.testing.expectEqualSlices(u8, &ticket, server.peer_psk_identity[0..server.peer_psk_identity_len]);
    try std.testing.expectEqual(@as(u32, 0x01020304), server.peer_psk_obfuscated_ticket_age);
    // The binder is 32 bytes computed by the client over the truncated
    // ClientHello transcript; it must be non-zero (not the placeholder).
    var binder_is_zero = true;
    for (server.peer_psk_binder) |b| {
        if (b != 0) {
            binder_is_zero = false;
            break;
        }
    }
    try std.testing.expect(!binder_is_zero);
}

test "Tls13Handshake initServerWithPsk derives matching client early traffic secret" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_allows_early_data = true;
    const action = try client.step();
    const client_hello = action.send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    try std.testing.expect(server.server_psk != null);
    try std.testing.expect(!server.server_early_traffic_secret_derived);
    server.provideData(client_hello);
    _ = try server.step();

    // After parsing the ClientHello, the server has derived the client
    // early traffic secret over the (shared) ClientHello transcript.
    try std.testing.expect(server.server_early_traffic_secret_derived);
    // The binder verifies against the matching PSK.
    try std.testing.expect(server.peer_psk_binder_valid);

    // Same PSK -> same early secret.
    try std.testing.expectEqualSlices(u8, &client.key_schedule.early_secret, &server.key_schedule.early_secret);

    // Recompute the expected secret directly from the ClientHello bytes the
    // client sent: same PSK (early secret) + same ClientHello transcript.
    var expected_ks = KeySchedule.initWithPsk(psk);
    var expected_th = TranscriptHash.init();
    expected_th.update(client_hello);
    const expected = expected_ks.deriveEarlyTrafficSecret(expected_th.current());
    try std.testing.expectEqualSlices(u8, &expected, &server.server_early_traffic_secret);

    // The server's peer (receive) 0-RTT secret must equal the client's
    // local (send) early traffic secret: same PSK -> same early secret,
    // same ClientHello -> same transcript hash.
    const client_early = client.key_schedule.deriveEarlyTrafficSecret(client.transcript.current());
    try std.testing.expectEqualSlices(u8, &client_early, &server.server_early_traffic_secret);
}

test "Tls13Handshake server selects matching ClientHello PSK identity beyond first" {
    const psk = @as([secret_len]u8, @splat(0xab));
    const matching_ticket = [_]u8{ 0x44, 0x55, 0x66, 0x77 };
    var hello_buf: [2048]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const hello = try appendClientHelloPskIdentityAndBinder(
        &hello_buf,
        base_hello.len,
        &matching_ticket,
        0x01020304,
        psk,
    );

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    try server.setServerPskIdentity(&matching_ticket);
    server.provideData(hello);
    _ = try server.step();

    try std.testing.expect(server.peer_offered_psk);
    try std.testing.expect(server.psk_selected);
    try std.testing.expectEqual(@as(u16, 1), server.psk_selected_identity);
    try std.testing.expect(server.peer_psk_binder_valid);
    try std.testing.expect(server.server_early_traffic_secret_derived);
    try std.testing.expectEqual(@as(usize, matching_ticket.len), server.peer_psk_identity_len);
    try std.testing.expectEqualSlices(u8, &matching_ticket, server.peer_psk_identity[0..server.peer_psk_identity_len]);
    try std.testing.expectEqual(@as(u32, 0x01020304), server.peer_psk_obfuscated_ticket_age);

    const server_hello_action = try server.step();
    const selected = try serverHelloExtension(
        server_hello_action.send_data.data,
        @backingInt(ExtType.pre_shared_key),
    );
    try std.testing.expectEqual(@as(usize, 2), selected.body_len);
    try std.testing.expectEqual(@as(u16, 1), readU16(server_hello_action.send_data.data[selected.body_offset..]));
}

test "Tls13Handshake server applies PSK ticket age policy" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    const ticket_age_add: u32 = 0x01020304;

    var valid_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(valid_client.session_ticket[0..ticket.len], &ticket);
    valid_client.session_ticket_len = ticket.len;
    valid_client.session_ticket_age_add = ticket_age_add +% 1000;
    valid_client.session_ticket_allows_early_data = true;
    const valid_hello = (try valid_client.step()).send_data.data;

    var valid_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    try valid_server.setServerPskTicketAgePolicy(ticket_age_add, 1000);
    valid_server.provideData(valid_hello);
    _ = try valid_server.step();
    try std.testing.expect(valid_server.psk_selected);
    try std.testing.expect(valid_server.peer_psk_binder_valid);
    try std.testing.expect(valid_server.server_early_traffic_secret_derived);

    var stale_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(stale_client.session_ticket[0..ticket.len], &ticket);
    stale_client.session_ticket_len = ticket.len;
    stale_client.session_ticket_age_add = ticket_age_add +% 1001;
    stale_client.session_ticket_allows_early_data = true;
    const stale_hello = (try stale_client.step()).send_data.data;

    var stale_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&[_]u8{ 0x30, 0x03, 0x01 }},
        .private_key_bytes = &(@as([32]u8, @splat(0x55))),
        .private_key_algorithm = .ed25519,
    }, &tp, psk);
    try stale_server.setServerPskTicketAgePolicy(ticket_age_add, 1000);
    stale_server.provideData(stale_hello);
    _ = try stale_server.step();
    try std.testing.expect(stale_server.peer_offered_psk);
    try std.testing.expect(stale_server.peer_offered_early_data);
    try std.testing.expect(!stale_server.psk_selected);
    try std.testing.expect(!stale_server.peer_psk_binder_valid);
    try std.testing.expect(!stale_server.server_early_traffic_secret_derived);
}

test "Tls13Handshake server consumes PSK identity through replay filter" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    var replay_filter = ServerPskReplayFilter.init(4);

    var first_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(first_client.session_ticket[0..ticket.len], &ticket);
    first_client.session_ticket_len = ticket.len;
    first_client.session_ticket_allows_early_data = true;
    const first_hello = (try first_client.step()).send_data.data;

    var first_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .server_psk_replay_filter = &replay_filter,
    }, &tp, psk);
    first_server.provideData(first_hello);
    _ = try first_server.step();
    try std.testing.expect(first_server.psk_selected);
    try std.testing.expect(first_server.peer_psk_binder_valid);
    try std.testing.expect(first_server.server_early_traffic_secret_derived);
    try std.testing.expectEqual(@as(usize, 1), replay_filter.entryCount());

    var replay_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(replay_client.session_ticket[0..ticket.len], &ticket);
    replay_client.session_ticket_len = ticket.len;
    replay_client.session_ticket_allows_early_data = true;
    const replay_hello = (try replay_client.step()).send_data.data;

    var replay_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&[_]u8{ 0x30, 0x03, 0x01 }},
        .private_key_bytes = &(@as([32]u8, @splat(0x55))),
        .private_key_algorithm = .ed25519,
        .server_psk_replay_filter = &replay_filter,
    }, &tp, psk);
    replay_server.provideData(replay_hello);
    _ = try replay_server.step();
    try std.testing.expect(replay_server.peer_offered_psk);
    try std.testing.expect(replay_server.peer_psk_binder_valid);
    try std.testing.expect(!replay_server.psk_selected);
    try std.testing.expect(!replay_server.server_early_traffic_secret_derived);
    try std.testing.expectEqual(@as(usize, 1), replay_filter.entryCount());
}

test "ServerPskReplayFilter snapshot restores retained identities" {
    var filter = ServerPskReplayFilter.init(2);
    try std.testing.expect(filter.consume("ticket-a"));
    try std.testing.expect(filter.consume("ticket-b"));
    try std.testing.expect(filter.consume("ticket-c"));
    try std.testing.expectEqual(@as(usize, 2), filter.entryCount());

    const snapshot = filter.exportSnapshot();
    try std.testing.expectEqual(@as(usize, 2), snapshot.entries().len);

    var restored = ServerPskReplayFilter.initWithSnapshot(1, snapshot);
    try std.testing.expectEqual(@as(usize, 1), restored.entryCount());
    try std.testing.expect(!restored.consume("ticket-c"));
    try std.testing.expect(restored.consume("ticket-b"));
    try std.testing.expectEqual(@as(usize, 1), restored.entryCount());

    var disabled = ServerPskReplayFilter.initWithSnapshot(0, snapshot);
    try std.testing.expectEqual(@as(usize, 0), disabled.entryCount());
    try std.testing.expect(!disabled.consume("ticket-c"));
}

test "Tls13Handshake server verifies PSK binder without deriving early secret when early_data absent" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    const action = try client.step();
    const client_hello = action.send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    server.provideData(client_hello);
    _ = try server.step();

    try std.testing.expect(server.peer_offered_psk);
    try std.testing.expect(!server.peer_offered_early_data);
    try std.testing.expect(server.peer_psk_binder_valid);
    try std.testing.expect(!server.server_early_traffic_secret_derived);
}

test "Tls13Handshake server replay filter does not block PSK without early data" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    var replay_filter = ServerPskReplayFilter.init(4);

    var first_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(first_client.session_ticket[0..ticket.len], &ticket);
    first_client.session_ticket_len = ticket.len;
    const first_hello = (try first_client.step()).send_data.data;

    var first_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .server_psk_replay_filter = &replay_filter,
    }, &tp, psk);
    first_server.provideData(first_hello);
    _ = try first_server.step();
    try std.testing.expect(first_server.peer_offered_psk);
    try std.testing.expect(!first_server.peer_offered_early_data);
    try std.testing.expect(first_server.psk_selected);
    try std.testing.expect(first_server.peer_psk_binder_valid);
    try std.testing.expect(!first_server.server_early_traffic_secret_derived);
    try std.testing.expectEqual(@as(usize, 0), replay_filter.entryCount());

    var second_client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(second_client.session_ticket[0..ticket.len], &ticket);
    second_client.session_ticket_len = ticket.len;
    const second_hello = (try second_client.step()).send_data.data;

    var second_server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .server_psk_replay_filter = &replay_filter,
    }, &tp, psk);
    second_server.provideData(second_hello);
    _ = try second_server.step();
    try std.testing.expect(second_server.peer_offered_psk);
    try std.testing.expect(!second_server.peer_offered_early_data);
    try std.testing.expect(second_server.psk_selected);
    try std.testing.expect(second_server.peer_psk_binder_valid);
    try std.testing.expect(!second_server.server_early_traffic_secret_derived);
    try std.testing.expectEqual(@as(usize, 0), replay_filter.entryCount());
}

test "Tls13Handshake server rejects mismatched PSK binder" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const client_psk = @as([secret_len]u8, @splat(0xab));
    const server_psk = @as([secret_len]u8, @splat(0xcd));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, client_psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    const action = try client.step();
    const client_hello = action.send_data.data;

    // Server is configured with a different PSK: the binder_key derived
    // from it will not match the one the client used.
    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, server_psk);
    server.provideData(client_hello);
    try std.testing.expectError(error.BadFinished, server.step());

    // Binder verification fails and the early traffic secret is NOT derived.
    try std.testing.expect(!server.peer_psk_binder_valid);
    try std.testing.expect(!server.server_early_traffic_secret_derived);
}

test "Tls13Handshake server selects valid PSK in ServerHello" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    const client_hello = (try client.step()).send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    server.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(server.peer_psk_binder_valid);
    try std.testing.expect(server.psk_selected);

    const server_hello_action = try server.step();
    try std.testing.expectEqual(EncryptionLevel.initial, server_hello_action.send_data.level);
    const selected = try serverHelloExtension(
        server_hello_action.send_data.data,
        @backingInt(ExtType.pre_shared_key),
    );
    try std.testing.expectEqual(@as(usize, 2), selected.body_len);
    try std.testing.expectEqual(@as(u16, 0), readU16(server_hello_action.send_data.data[selected.body_offset..]));

    client.provideData(server_hello_action.send_data.data);
    try std.testing.expect(std.meta.activeTag(try client.step()) == ._continue);
    try std.testing.expect(client.psk_selected);
}

test "Tls13Handshake client accepts ServerHello PSK selection before key_share" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    _ = try client.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var server_hello_buf: [160]u8 = undefined;
    const server_hello_len = buildServerHelloWithPskBeforeKeyShare(&server_hello_buf, server_public);

    client.provideData(server_hello_buf[0..server_hello_len]);
    try std.testing.expect(std.meta.activeTag(try client.step()) == ._continue);
    try std.testing.expect(client.psk_selected);
}

test "Tls13Handshake client rejects ServerHello PSK selection not offered by current ClientHello" {
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try client.step();
    try std.testing.expect(!client.client_offered_psk);
    const transcript_before = client.transcript.current();

    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    client.has_psk = true;
    client.key_schedule = KeySchedule.initWithPsk(psk);
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var server_hello_buf: [160]u8 = undefined;
    const server_hello_len = buildServerHelloWithPskBeforeKeyShare(&server_hello_buf, server_public);

    client.provideData(server_hello_buf[0..server_hello_len]);
    try std.testing.expectError(error.DecodeError, client.step());
    try std.testing.expect(!client.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &client.transcript.current());
    try std.testing.expect(!client.key_schedule.handshake_secret_derived);
    try std.testing.expect(!client.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, client.state);
}

test "Tls13Handshake client rejects invalid ServerHello X25519 key share without selecting PSK" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    _ = try client.step();
    const transcript_before = client.transcript.current();

    var server_hello_buf: [160]u8 = undefined;
    const server_hello_len = buildServerHelloWithPskBeforeKeyShare(&server_hello_buf, @as([32]u8, @splat(0)));

    client.provideData(server_hello_buf[0..server_hello_len]);
    try std.testing.expectError(error.DecodeError, client.step());
    try std.testing.expect(!client.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &client.transcript.current());
    try std.testing.expect(!client.key_schedule.handshake_secret_derived);
    try std.testing.expect(!client.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, client.state);
}

test "Tls13Handshake client resets key schedule when PSK is not selected" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    const client_hello = (try client.step()).send_data.data;

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var server_hello_buf: [160]u8 = undefined;
    const server_hello_len = buildServerHello(
        &server_hello_buf,
        server_public,
        cipher_aes_128_gcm_sha256,
        true,
        true,
    );
    const server_hello = server_hello_buf[0..server_hello_len];

    client.provideData(server_hello);
    try std.testing.expect(std.meta.activeTag(try client.step()) == ._continue);
    try std.testing.expect(!client.psk_selected);

    const install = try client.step();
    try std.testing.expectEqual(EncryptionLevel.handshake, install.install_keys.level);

    var transcript = TranscriptHash.init();
    transcript.update(client_hello);
    transcript.update(server_hello);
    const shared = try X25519.scalarmult(client.x25519_secret, server_public);

    var expected_schedule = KeySchedule.init();
    expected_schedule.deriveHandshakeSecrets(&shared, transcript.current());
    const expected_seal = KeySchedule.deriveQuicKeys(expected_schedule.client_handshake_traffic_secret);
    const expected_open = KeySchedule.deriveQuicKeys(expected_schedule.server_handshake_traffic_secret);

    var leaked_psk_schedule = KeySchedule.initWithPsk(psk);
    leaked_psk_schedule.deriveHandshakeSecrets(&shared, transcript.current());
    const leaked_psk_seal = KeySchedule.deriveQuicKeys(leaked_psk_schedule.client_handshake_traffic_secret);

    try std.testing.expectEqualSlices(u8, &expected_seal.key, &install.install_keys.seal.key);
    try std.testing.expectEqualSlices(u8, &expected_seal.iv, &install.install_keys.seal.iv);
    try std.testing.expectEqualSlices(u8, &expected_seal.hp, &install.install_keys.seal.hp);
    try std.testing.expectEqualSlices(u8, &expected_open.key, &install.install_keys.open.key);
    try std.testing.expectEqualSlices(u8, &expected_open.iv, &install.install_keys.open.iv);
    try std.testing.expectEqualSlices(u8, &expected_open.hp, &install.install_keys.open.hp);
    try std.testing.expect(!std.mem.eql(u8, &leaked_psk_seal.key, &install.install_keys.seal.key));
}

test "Tls13Handshake server selects PSK only for matching ticket identity" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_allows_early_data = true;
    const client_hello = (try client.step()).send_data.data;

    var matching = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    try matching.setServerPskIdentity(&ticket);
    matching.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try matching.step()) == ._continue);
    try std.testing.expect(matching.peer_psk_binder_valid);
    try std.testing.expect(matching.psk_selected);
    try std.testing.expect(matching.server_early_traffic_secret_derived);

    var mismatched = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&[_]u8{ 0x30, 0x03, 0x01 }},
        .private_key_bytes = &(@as([32]u8, @splat(0x55))),
        .private_key_algorithm = .ed25519,
    }, &tp, psk);
    const other_ticket = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    try mismatched.setServerPskIdentity(&other_ticket);
    mismatched.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try mismatched.step()) == ._continue);
    try std.testing.expect(!mismatched.peer_psk_binder_valid);
    try std.testing.expect(!mismatched.psk_selected);
    try std.testing.expect(!mismatched.server_early_traffic_secret_derived);
    const no_psk_schedule = KeySchedule.init();
    try std.testing.expectEqualSlices(u8, &no_psk_schedule.early_secret, &mismatched.key_schedule.early_secret);

    const server_hello_action = try mismatched.step();
    try std.testing.expectEqual(EncryptionLevel.initial, server_hello_action.send_data.level);
    try std.testing.expectError(
        error.TestUnexpectedResult,
        serverHelloExtension(server_hello_action.send_data.data, @backingInt(ExtType.pre_shared_key)),
    );
}

test "Tls13Handshake configured server PSK does not seed non PSK handshakes" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));

    var client = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);
    const client_hello = (try client.step()).send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    server.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(!server.peer_offered_psk);
    try std.testing.expect(!server.psk_selected);
    const no_psk_schedule = KeySchedule.init();
    try std.testing.expectEqualSlices(u8, &no_psk_schedule.early_secret, &server.key_schedule.early_secret);
}

test "Tls13Handshake server EncryptedExtensions signals accepted early data" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_allows_early_data = true;
    const client_hello = (try client.step()).send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    server.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(server.server_early_traffic_secret_derived);
    server.server_accepts_early_data = true;
    try std.testing.expectEqual(EncryptionLevel.initial, (try server.step()).send_data.level);
    try std.testing.expectEqual(EncryptionLevel.handshake, (try server.step()).install_keys.level);

    const ee_action = try server.step();
    try std.testing.expectEqual(EncryptionLevel.handshake, ee_action.send_data.level);
    const early_ext = try encryptedExtensionsExtension(
        ee_action.send_data.data,
        @backingInt(ExtType.early_data),
    );
    try std.testing.expectEqual(@as(usize, 0), early_ext.body_len);
}

test "Tls13Handshake server EncryptedExtensions omits rejected early data" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp, psk);
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_allows_early_data = true;
    const client_hello = (try client.step()).send_data.data;

    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &tp, psk);
    server.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(server.server_early_traffic_secret_derived);
    try std.testing.expect(!server.server_accepts_early_data);
    try std.testing.expectEqual(EncryptionLevel.initial, (try server.step()).send_data.level);
    try std.testing.expectEqual(EncryptionLevel.handshake, (try server.step()).install_keys.level);

    const ee_action = try server.step();
    try std.testing.expectEqual(EncryptionLevel.handshake, ee_action.send_data.level);
    try std.testing.expectError(
        error.TestUnexpectedResult,
        encryptedExtensionsExtension(ee_action.send_data.data, @backingInt(ExtType.early_data)),
    );
}

test "Tls13Handshake client accepts EncryptedExtensions early data only when offered" {
    const psk = @as([secret_len]u8, @splat(0xab));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    var allowed = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    @memcpy(allowed.session_ticket[0..ticket.len], &ticket);
    allowed.session_ticket_len = ticket.len;
    allowed.session_ticket_allows_early_data = true;
    allowed.psk_selected = true;
    allowed.client_offered_early_data = true;
    var allowed_ee: [256]u8 = undefined;
    allowed.provideData(allowed_ee[0..buildEncryptedExtensionsWithEarlyData(&allowed_ee, "", &[_]u8{0x01}, true)]);
    try std.testing.expect(std.meta.activeTag(try allowed.clientProcessEncryptedExtensions()) == ._continue);
    try std.testing.expect(allowed.server_accepted_early_data);

    var not_selected = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    @memcpy(not_selected.session_ticket[0..ticket.len], &ticket);
    not_selected.session_ticket_len = ticket.len;
    not_selected.session_ticket_allows_early_data = true;
    var not_selected_ee: [256]u8 = undefined;
    not_selected.provideData(not_selected_ee[0..buildEncryptedExtensionsWithEarlyData(&not_selected_ee, "", &[_]u8{0x01}, true)]);
    try std.testing.expectError(error.DecodeError, not_selected.clientProcessEncryptedExtensions());

    var not_allowed = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    @memcpy(not_allowed.session_ticket[0..ticket.len], &ticket);
    not_allowed.session_ticket_len = ticket.len;
    not_allowed.psk_selected = true;
    var not_allowed_ee: [256]u8 = undefined;
    not_allowed.provideData(not_allowed_ee[0..buildEncryptedExtensionsWithEarlyData(&not_allowed_ee, "", &[_]u8{0x01}, true)]);
    try std.testing.expectError(error.DecodeError, not_allowed.clientProcessEncryptedExtensions());
}

test "Tls13Handshake rejects invalid server PSK identity configuration" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    try std.testing.expectError(error.DecodeError, server.setServerPskIdentity(&[_]u8{}));

    var oversized: [4097]u8 = undefined;
    @memset(&oversized, 0xcc);
    try std.testing.expectError(error.DecodeError, server.setServerPskIdentity(&oversized));
}

test "TranscriptHash is empty hash on init" {
    const th = TranscriptHash.init();
    const hash = th.current();
    // SHA-256 of empty string
    const expected = [_]u8{
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    try std.testing.expectEqualSlices(u8, &expected, &hash);
}

test "TranscriptHash update changes hash" {
    var th = TranscriptHash.init();
    const empty_hash = th.current();
    th.update("ClientHello");
    const updated_hash = th.current();
    try std.testing.expect(!std.mem.eql(u8, &empty_hash, &updated_hash));
}

test "TranscriptHash snapshot does not consume state" {
    var th = TranscriptHash.init();
    th.update("message1");
    const snapshot = th.current();
    th.update("message2");
    const final_hash = th.current();
    try std.testing.expect(!std.mem.eql(u8, &snapshot, &final_hash));
}

test "KeySchedule handshake secrets differ for client and server" {
    const ks = KeySchedule.init();
    var ks_copy = ks;
    const shared_secret = @as([32]u8, @splat(0x42));
    const transcript = @as([32]u8, @splat(0x00));
    ks_copy.deriveHandshakeSecrets(&shared_secret, transcript);
    try std.testing.expect(ks_copy.handshake_secret_derived);
    try std.testing.expect(!std.mem.eql(
        u8,
        &ks_copy.client_handshake_traffic_secret,
        &ks_copy.server_handshake_traffic_secret,
    ));
}

// ─── TLS 1.3 constants ──────────────────────────────────────────────

const HandshakeType = enum(u8) {
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    encrypted_extensions = 8,
    certificate = 11,
    certificate_request = 13,
    certificate_verify = 15,
    finished = 20,
};

const ExtType = enum(u16) {
    server_name = 0x0000,
    supported_groups = 0x000A,
    signature_algorithms = 0x000D,
    alpn = 0x0010,
    pre_shared_key = 0x0029,
    psk_key_exchange_modes = 0x002D,
    certificate_authorities = 0x002F,
    early_data = 0x002A,
    supported_versions = 0x002B,
    key_share = 0x0033,
    quic_transport_parameters = 0x0039,
};

const cipher_aes_128_gcm_sha256: u16 = 0x1301;
const cipher_chacha20_poly1305_sha256: u16 = 0x1303;
const group_x25519: u16 = 0x001D;
const group_secp256r1: u16 = 0x0017;
const group_secp384r1: u16 = 0x0018;
const P256 = crypto.ecc.P256;
const P384 = crypto.ecc.P384;
const legacy_version_tls_1_2: u16 = 0x0303;
const version_tls_1_3: u16 = 0x0304;
const hello_retry_request_random = [_]u8{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
    0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
};

const sig_ecdsa_secp256r1_sha256: u16 = 0x0403;
const sig_ecdsa_secp384r1_sha384: u16 = 0x0503;
const sig_ed25519: u16 = 0x0807;
const sig_rsa_pss_rsae_sha256: u16 = 0x0804;
const max_new_session_ticket_lifetime_sec: u32 = 604800;

fn signatureSchemeForPrivateKeyAlgorithm(algorithm: PrivateKeyAlgorithm) u16 {
    return switch (algorithm) {
        .ecdsa_p256_sha256 => sig_ecdsa_secp256r1_sha256,
        .ecdsa_p384_sha384 => sig_ecdsa_secp384r1_sha384,
        .ed25519 => sig_ed25519,
        .rsa_pss_rsae_sha256 => sig_rsa_pss_rsae_sha256,
    };
}

fn certificateVerifySignatureSchemeSupported(scheme: u16) bool {
    return scheme == sig_ecdsa_secp256r1_sha256 or
        scheme == sig_ecdsa_secp384r1_sha384 or
        scheme == sig_rsa_pss_rsae_sha256 or
        scheme == sig_ed25519;
}

fn validateServerCertificatePrivateKey(config: TlsConfig) HandshakeError!void {
    const private_key = config.private_key_bytes orelse return error.BadCertificate;
    switch (config.private_key_algorithm) {
        .ecdsa_p256_sha256 => {
            if (private_key.len != 32) return error.BadCertificate;
            _ = EcdsaP256Sha256.SecretKey.fromBytes(private_key[0..32].*) catch return error.BadCertificate;
        },
        .ecdsa_p384_sha384 => {
            if (private_key.len != 48) return error.BadCertificate;
            _ = EcdsaP384Sha384.SecretKey.fromBytes(private_key[0..48].*) catch return error.BadCertificate;
        },
        .ed25519 => {
            if (private_key.len != 32) return error.BadCertificate;
            _ = Ed25519.KeyPair.generateDeterministic(private_key[0..32].*) catch return error.BadCertificate;
        },
        .rsa_pss_rsae_sha256 => _ = parseRsaPrivateKey(private_key) catch return error.BadCertificate,
    }
}

fn validateClientCertificatePrivateKey(config: TlsConfig) HandshakeError!void {
    const private_key = config.client_private_key_bytes orelse return error.BadCertificate;
    switch (config.client_private_key_algorithm) {
        .ecdsa_p256_sha256 => {
            if (private_key.len != 32) return error.BadCertificate;
            _ = EcdsaP256Sha256.SecretKey.fromBytes(private_key[0..32].*) catch return error.BadCertificate;
        },
        .ecdsa_p384_sha384 => {
            if (private_key.len != 48) return error.BadCertificate;
            _ = EcdsaP384Sha384.SecretKey.fromBytes(private_key[0..48].*) catch return error.BadCertificate;
        },
        .ed25519 => {
            if (private_key.len != 32) return error.BadCertificate;
            _ = Ed25519.KeyPair.generateDeterministic(private_key[0..32].*) catch return error.BadCertificate;
        },
        .rsa_pss_rsae_sha256 => _ = parseRsaPrivateKey(private_key) catch return error.BadCertificate,
    }
}

const RsaPrivateKey = struct {
    modulus: []const u8,
    private_exponent: []const u8,
};

/// Decode a two-prime PKCS#1 RSA key used by TLS 1.3 RSA-PSS. Only n and d
/// are retained: they are sufficient for constant-time modular exponentiation
/// and deliberately avoid a second, unblinded CRT implementation.
fn parseRsaPrivateKey(der: []const u8) HandshakeError!RsaPrivateKey {
    var root_index: usize = 0;
    const sequence = try nextDerElement(der, &root_index);
    if (sequence.tag != 0x30 or root_index != der.len) return error.BadCertificate;

    var index: usize = 0;
    const version = try nextPositiveDerInteger(sequence.content, &index);
    if (!std.mem.eql(u8, version, &.{0})) return error.BadCertificate;
    const modulus_bytes = try nextPositiveDerInteger(sequence.content, &index);
    const public_exponent = try nextPositiveDerInteger(sequence.content, &index);
    const private_exponent = try nextPositiveDerInteger(sequence.content, &index);
    // Require the complete two-prime RSAPrivateKey structure even though its
    // CRT fields are intentionally not used by the signing implementation.
    inline for (0..5) |_| _ = try nextPositiveDerInteger(sequence.content, &index);
    if (index != sequence.content.len) return error.BadCertificate;

    switch (modulus_bytes.len) {
        256, 384, 512 => {},
        else => return error.BadCertificate,
    }
    if (modulus_bytes[0] & 0x80 == 0 or modulus_bytes[modulus_bytes.len - 1] & 1 == 0) return error.BadCertificate;
    if (public_exponent.len > 4 or public_exponent[public_exponent.len - 1] & 1 == 0) return error.BadCertificate;
    var public_exponent_value: u32 = 0;
    for (public_exponent) |byte| public_exponent_value = (public_exponent_value << 8) | byte;
    if (public_exponent_value < 3) return error.BadCertificate;
    if (private_exponent.len == 1 and private_exponent[0] == 0) return error.BadCertificate;
    if (private_exponent[private_exponent.len - 1] & 1 == 0) return error.BadCertificate;

    const modulus = RsaModulus.fromBytes(modulus_bytes, .big) catch return error.BadCertificate;
    _ = RsaModulus.Fe.fromBytes(modulus, private_exponent, .big) catch return error.BadCertificate;
    return .{ .modulus = modulus_bytes, .private_exponent = private_exponent };
}

/// Return a canonical positive DER INTEGER. Rejecting negative values and
/// redundant leading zeroes keeps malformed key material out of bigint code.
fn nextPositiveDerInteger(input: []const u8, index: *usize) HandshakeError![]const u8 {
    const element = try nextDerElement(input, index);
    if (element.tag != 0x02 or element.content.len == 0) return error.BadCertificate;
    if (element.content[0] == 0) {
        // Zero itself is encoded as a single zero byte. Positive values whose
        // high bit is set require exactly one leading zero byte.
        if (element.content.len == 1) return element.content;
        if (element.content[1] & 0x80 == 0) return error.BadCertificate;
        return element.content[1..];
    }
    if (element.content[0] & 0x80 != 0) return error.BadCertificate;
    return element.content;
}

/// Produce a TLS 1.3 rsa_pss_rsae_sha256 signature from a PKCS#1 private key.
/// Zig's finite-field implementation uses the secret-exponent path whenever
/// side-channel mitigations are enabled (the default Zig crypto setting).
fn signRsaPssSha256(private_key_der: []const u8, msg: []const u8, out: []u8) HandshakeError![]const u8 {
    if (comptime std.options.side_channels_mitigations == .none) return error.InternalError;
    const private_key = try parseRsaPrivateKey(private_key_der);
    switch (private_key.modulus.len) {
        inline 256, 384, 512 => |modulus_len| {
            if (out.len < modulus_len) return error.InternalError;
            const encoded = try encodeRsaPssSha256(modulus_len, private_key.modulus, msg);
            const modulus = RsaModulus.fromBytes(private_key.modulus, .big) catch return error.InternalError;
            const message = RsaModulus.Fe.fromBytes(modulus, &encoded, .big) catch return error.InternalError;
            const signature = modulus.powWithEncodedExponent(message, private_key.private_exponent, .big) catch return error.InternalError;
            signature.toBytes(out[0..modulus_len], .big) catch return error.InternalError;
            return out[0..modulus_len];
        },
        else => return error.BadCertificate,
    }
}

/// EMSA-PSS-ENCODE with SHA-256, MGF1-SHA256 and a 32-byte salt, as required
/// by TLS 1.3's rsa_pss_rsae_sha256 scheme (RFC 8446 section 4.2.3).
fn encodeRsaPssSha256(comptime modulus_len: usize, modulus_bytes: []const u8, msg: []const u8) HandshakeError![modulus_len]u8 {
    const modulus = RsaModulus.fromBytes(modulus_bytes, .big) catch return error.BadCertificate;
    const em_bits = modulus.bits() - 1;
    const em_len = (em_bits + 7) / 8;
    if (em_len != modulus_len or em_len < Sha256.digest_length * 2 + 2) return error.BadCertificate;

    var message_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(msg, &message_hash, .{});
    var salt: [Sha256.digest_length]u8 = undefined;
    secureRandomBytes(&salt);

    var hash_input: [8 + Sha256.digest_length * 2]u8 = @as([(8 + Sha256.digest_length * 2)]u8, @splat(0));
    @memcpy(hash_input[8..][0..message_hash.len], &message_hash);
    @memcpy(hash_input[8 + message_hash.len ..], &salt);
    var h: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&hash_input, &h, .{});

    const db_len = modulus_len - Sha256.digest_length - 1;
    var encoded: [modulus_len]u8 = @as([modulus_len]u8, @splat(0));
    encoded[db_len - salt.len - 1] = 1;
    @memcpy(encoded[db_len - salt.len .. db_len], &salt);
    try mgf1Sha256(encoded[0..db_len], &h);
    const zero_bits = modulus_len * 8 - em_bits;
    encoded[0] &= @as(u8, 0xff) >> @intCast(zero_bits);
    @memcpy(encoded[db_len .. db_len + h.len], &h);
    encoded[modulus_len - 1] = 0xbc;
    return encoded;
}

/// XOR MGF1-SHA256 output into `masked_db`.
fn mgf1Sha256(masked_db: []u8, seed: *const [Sha256.digest_length]u8) HandshakeError!void {
    var input: [Sha256.digest_length + 4]u8 = undefined;
    @memcpy(input[0..Sha256.digest_length], seed);
    var counter: u32 = 0;
    var offset: usize = 0;
    while (offset < masked_db.len) : (counter += 1) {
        std.mem.writeInt(u32, input[Sha256.digest_length..], counter, .big);
        var block: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(&input, &block, .{});
        const length = @min(block.len, masked_db.len - offset);
        for (masked_db[offset..][0..length], block[0..length]) |*byte, mask| byte.* ^= mask;
        offset += length;
    }
}

fn validateRequiredClientAuth(config: TlsConfig) HandshakeError!void {
    if (!config.require_client_auth) return;
    if (config.client_ca_bundle == null or config.now_sec == null) return error.BadCertificate;
}

const DerElement = struct {
    tag: u8,
    content: []const u8,
};

/// Read one definite-length DER element and advance `index` past it.
///
/// TLS certificates are DER, so indefinite lengths and non-canonical long
/// forms are rejected instead of being accepted as BER.
fn nextDerElement(input: []const u8, index: *usize) HandshakeError!DerElement {
    if (index.* >= input.len) return error.BadCertificate;
    const tag = input[index.*];
    index.* += 1;
    if (index.* >= input.len) return error.BadCertificate;

    const first_len = input[index.*];
    index.* += 1;
    var content_len: usize = 0;
    if (first_len < 0x80) {
        content_len = first_len;
    } else {
        const length_octets = @as(usize, first_len & 0x7f);
        if (length_octets == 0 or length_octets > @sizeOf(usize) or index.* + length_octets > input.len) {
            return error.BadCertificate;
        }
        if (length_octets > 1 and input[index.*] == 0) return error.BadCertificate;
        for (input[index.*..][0..length_octets]) |byte| {
            content_len = std.math.mul(usize, content_len, 256) catch return error.BadCertificate;
            content_len = std.math.add(usize, content_len, @as(usize, byte)) catch return error.BadCertificate;
        }
        if (content_len < 128) return error.BadCertificate;
        index.* += length_octets;
    }
    const content_end = std.math.add(usize, index.*, content_len) catch return error.BadCertificate;
    if (content_end > input.len) return error.BadCertificate;
    const content = input[index.*..content_end];
    index.* = content_end;
    return .{ .tag = tag, .content = content };
}

const CertificateExtensions = struct {
    basic_constraints: ?[]const u8 = null,
    extended_key_usage: ?[]const u8 = null,
    key_usage: ?[]const u8 = null,
};

/// Extract the RFC 5280 extensions that constrain whether a certificate can
/// act as a TLS leaf or issuing CA. Non-critical extensions outside this
/// narrow parser are ignored; critical extensions must be understood.
fn certificateExtensions(cert_der: []const u8) HandshakeError!CertificateExtensions {
    const eku_extension_oid = [_]u8{ 0x55, 0x1d, 0x25 }; // 2.5.29.37
    const basic_constraints_extension_oid = [_]u8{ 0x55, 0x1d, 0x13 }; // 2.5.29.19
    const key_usage_extension_oid = [_]u8{ 0x55, 0x1d, 0x0f }; // 2.5.29.15

    var certificate_index: usize = 0;
    const certificate = try nextDerElement(cert_der, &certificate_index);
    if (certificate.tag != 0x30 or certificate_index != cert_der.len) return error.BadCertificate;

    var certificate_body_index: usize = 0;
    const tbs_certificate = try nextDerElement(certificate.content, &certificate_body_index);
    if (tbs_certificate.tag != 0x30) return error.BadCertificate;

    var tbs_index: usize = 0;
    if (tbs_index < tbs_certificate.content.len and tbs_certificate.content[tbs_index] == 0xa0) {
        _ = try nextDerElement(tbs_certificate.content, &tbs_index); // version
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
    inline for (0..6) |_| _ = try nextDerElement(tbs_certificate.content, &tbs_index);

    var result: CertificateExtensions = .{};
    var have_extensions = false;
    while (tbs_index < tbs_certificate.content.len) {
        const optional_field = try nextDerElement(tbs_certificate.content, &tbs_index);
        switch (optional_field.tag) {
            0x81, 0x82 => {}, // issuerUniqueID / subjectUniqueID
            0xa3 => {
                if (have_extensions) return error.BadCertificate;
                have_extensions = true;
                var outer_extensions_index: usize = 0;
                const extensions = try nextDerElement(optional_field.content, &outer_extensions_index);
                if (extensions.tag != 0x30 or outer_extensions_index != optional_field.content.len) return error.BadCertificate;

                var extensions_index: usize = 0;
                while (extensions_index < extensions.content.len) {
                    const extension = try nextDerElement(extensions.content, &extensions_index);
                    if (extension.tag != 0x30) return error.BadCertificate;
                    var extension_index: usize = 0;
                    const extension_oid = try nextDerElement(extension.content, &extension_index);
                    if (extension_oid.tag != 0x06) return error.BadCertificate;
                    const maybe_critical = try nextDerElement(extension.content, &extension_index);
                    const critical = maybe_critical.tag == 0x01 and blk: {
                        if (maybe_critical.content.len != 1 or
                            (maybe_critical.content[0] != 0x00 and maybe_critical.content[0] != 0xff)) return error.BadCertificate;
                        break :blk maybe_critical.content[0] == 0xff;
                    };
                    const extension_value = if (maybe_critical.tag == 0x01) blk: {
                        break :blk try nextDerElement(extension.content, &extension_index);
                    } else maybe_critical;
                    if (extension_value.tag != 0x04 or extension_index != extension.content.len) return error.BadCertificate;
                    if (std.mem.eql(u8, extension_oid.content, &basic_constraints_extension_oid)) {
                        if (result.basic_constraints != null) return error.BadCertificate;
                        result.basic_constraints = extension_value.content;
                    } else if (std.mem.eql(u8, extension_oid.content, &eku_extension_oid)) {
                        if (result.extended_key_usage != null) return error.BadCertificate;
                        result.extended_key_usage = extension_value.content;
                    } else if (std.mem.eql(u8, extension_oid.content, &key_usage_extension_oid)) {
                        if (result.key_usage != null) return error.BadCertificate;
                        result.key_usage = extension_value.content;
                    } else if (critical) {
                        return error.BadCertificate;
                    }
                }
            },
            else => return error.BadCertificate,
        }
    }
    return result;
}

/// Returns the RFC 5280 path-length limit declared by an issuing CA, if any.
/// The caller applies it to the number of peer-supplied intermediate CAs below
/// this issuer in the certificate path.
fn certificateAuthorityPathLength(cert_der: []const u8) HandshakeError!?usize {
    const extensions = try certificateExtensions(cert_der);
    const basic_constraints = extensions.basic_constraints orelse return error.BadCertificate;
    var constraints_index: usize = 0;
    const constraints = try nextDerElement(basic_constraints, &constraints_index);
    if (constraints.tag != 0x30 or constraints_index != basic_constraints.len) return error.BadCertificate;

    var value_index: usize = 0;
    const ca = try nextDerElement(constraints.content, &value_index);
    if (ca.tag != 0x01 or ca.content.len != 1 or ca.content[0] != 0xff) return error.BadCertificate;
    var path_length: ?usize = null;
    if (value_index < constraints.content.len) {
        const path_len = try nextDerElement(constraints.content, &value_index);
        if (path_len.tag != 0x02 or path_len.content.len == 0) return error.BadCertificate;
        var integer = path_len.content;
        if (integer[0] == 0) {
            if (integer.len == 1) {
                path_length = 0;
            } else {
                if ((integer[1] & 0x80) == 0) return error.BadCertificate;
                integer = integer[1..];
            }
        } else if ((integer[0] & 0x80) != 0) return error.BadCertificate;

        if (path_length == null) {
            var parsed: usize = 0;
            for (integer) |byte| {
                parsed = std.math.mul(usize, parsed, 256) catch return error.BadCertificate;
                parsed = std.math.add(usize, parsed, @as(usize, byte)) catch return error.BadCertificate;
            }
            path_length = parsed;
        }
    }
    if (value_index != constraints.content.len) return error.BadCertificate;

    if (extensions.key_usage) |key_usage| {
        var key_usage_index: usize = 0;
        const bits = try nextDerElement(key_usage, &key_usage_index);
        if (bits.tag != 0x03 or key_usage_index != key_usage.len or bits.content.len < 2 or bits.content[0] > 7 or (bits.content[1] & 0x04) == 0) return error.BadCertificate;
    }
    return path_length;
}

fn requireCertificateAuthority(cert_der: []const u8) HandshakeError!void {
    _ = try certificateAuthorityPathLength(cert_der);
}

/// Enforce rustls/webpki's TLS leaf extended-key-usage policy. An absent EKU
/// is unrestricted; when present, it must permit the TLS role.
fn requireLeafCertificateUsage(cert_der: []const u8, required_eku_oid: []const u8) HandshakeError!void {
    const any_extended_key_usage_oid = [_]u8{ 0x55, 0x1d, 0x25, 0x00 }; // 2.5.29.37.0
    const extensions = try certificateExtensions(cert_der);
    if (extensions.extended_key_usage) |extended_key_usage| {
        var eku_index: usize = 0;
        const key_purposes = try nextDerElement(extended_key_usage, &eku_index);
        if (key_purposes.tag != 0x30 or eku_index != extended_key_usage.len) return error.BadCertificate;
        var key_purpose_index: usize = 0;
        while (key_purpose_index < key_purposes.content.len) {
            const key_purpose = try nextDerElement(key_purposes.content, &key_purpose_index);
            if (key_purpose.tag != 0x06) return error.BadCertificate;
            if (std.mem.eql(u8, key_purpose.content, required_eku_oid) or
                std.mem.eql(u8, key_purpose.content, &any_extended_key_usage_oid)) break;
        } else return error.BadCertificate;
    }
}

/// Enforce the RFC 5280 extended-key-usage constraint corresponding to
/// rustls/webpki's `KeyUsage::client_auth()`.
fn requireClientAuthenticationEku(cert_der: []const u8) HandshakeError!void {
    const client_auth_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 }; // 1.3.6.1.5.5.7.3.2
    return requireLeafCertificateUsage(cert_der, &client_auth_oid);
}

fn requireServerAuthenticationEku(cert_der: []const u8) HandshakeError!void {
    const server_auth_oid = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }; // 1.3.6.1.5.5.7.3.1
    return requireLeafCertificateUsage(cert_der, &server_auth_oid);
}

fn validateServerCertificateChain(cert_chain_der: []const []const u8, output_limit: usize) HandshakeError!void {
    if (cert_chain_der.len == 0 or output_limit < 8) return error.BadCertificate;
    var encoded_len: usize = 8;
    for (cert_chain_der) |cert_der| {
        if (cert_der.len == 0 or cert_der.len > 0xFF_FF_FF) return error.BadCertificate;
        const entry_len = std.math.add(usize, cert_der.len, 5) catch return error.BadCertificate;
        encoded_len = std.math.add(usize, encoded_len, entry_len) catch return error.BadCertificate;
        if (encoded_len > output_limit) return error.BadCertificate;
    }
    const list_len = encoded_len - 8;
    if (list_len > 0xFF_FF_FF) return error.BadCertificate;
    const message_len = encoded_len - 4;
    if (message_len > 0xFF_FF_FF) return error.BadCertificate;
}

fn clientHelloKnownExtensionBit(ext_type: u16) ?u4 {
    return switch (ext_type) {
        @backingInt(ExtType.server_name) => 0,
        @backingInt(ExtType.supported_groups) => 1,
        @backingInt(ExtType.signature_algorithms) => 2,
        @backingInt(ExtType.alpn) => 3,
        @backingInt(ExtType.pre_shared_key) => 4,
        @backingInt(ExtType.early_data) => 5,
        @backingInt(ExtType.psk_key_exchange_modes) => 6,
        @backingInt(ExtType.supported_versions) => 7,
        @backingInt(ExtType.key_share) => 8,
        @backingInt(ExtType.quic_transport_parameters) => 9,
        else => null,
    };
}

fn serverHelloKnownExtensionBit(ext_type: u16) ?u4 {
    return switch (ext_type) {
        @backingInt(ExtType.supported_versions) => 0,
        @backingInt(ExtType.key_share) => 1,
        @backingInt(ExtType.pre_shared_key) => 2,
        else => null,
    };
}

fn encryptedExtensionsKnownExtensionBit(ext_type: u16) ?u4 {
    return switch (ext_type) {
        @backingInt(ExtType.alpn) => 0,
        @backingInt(ExtType.quic_transport_parameters) => 1,
        @backingInt(ExtType.early_data) => 2,
        else => null,
    };
}

fn extensionTypeSeenBefore(extensions: []const u8, current_header_offset: usize, ext_type: u16) bool {
    var pos: usize = 0;
    while (pos < current_header_offset) {
        if (pos + 4 > current_header_offset) return false;
        const current_type = readU16(extensions[pos..]);
        const current_len = readU16(extensions[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > current_header_offset) return false;
        if (current_type == ext_type) return true;
        pos += current_len;
    }
    return false;
}

fn validateExtensionVector(extensions: []const u8) HandshakeError!void {
    var pos: usize = 0;
    while (pos < extensions.len) {
        if (pos + 4 > extensions.len) return error.DecodeError;
        const header_offset = pos;
        const ext_type = readU16(extensions[pos..]);
        const ext_len = readU16(extensions[pos + 2 ..]);
        pos += 4;
        if (pos + ext_len > extensions.len) return error.DecodeError;
        if (extensionTypeSeenBefore(extensions, header_offset, ext_type)) return error.DecodeError;
        pos += ext_len;
    }
}

fn keyShareGroupSeenBefore(key_shares: []const u8, current_entry_offset: usize, group: u16) bool {
    var pos: usize = 0;
    while (pos < current_entry_offset) {
        if (pos + 4 > current_entry_offset) return false;
        const current_group = readU16(key_shares[pos..]);
        const current_len = readU16(key_shares[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > current_entry_offset) return false;
        if (current_group == group) return true;
        pos += current_len;
    }
    return false;
}

fn namedGroupSeenBefore(groups: []const u8, current_group_offset: usize, group: u16) bool {
    var pos: usize = 0;
    while (pos < current_group_offset) : (pos += 2) {
        if (pos + 2 > current_group_offset) return false;
        if (readU16(groups[pos..]) == group) return true;
    }
    return false;
}

fn signatureSchemeSeenBefore(schemes: []const u8, current_scheme_offset: usize, scheme: u16) bool {
    var pos: usize = 0;
    while (pos < current_scheme_offset) : (pos += 2) {
        if (pos + 2 > current_scheme_offset) return false;
        if (readU16(schemes[pos..]) == scheme) return true;
    }
    return false;
}

fn pskKeyExchangeModeSeenBefore(modes: []const u8, current_mode_offset: usize, mode: u8) bool {
    var pos: usize = 0;
    while (pos < current_mode_offset) : (pos += 1) {
        if (modes[pos] == mode) return true;
    }
    return false;
}

fn tlsVersionSeenBefore(versions: []const u8, current_version_offset: usize, version: u16) bool {
    var pos: usize = 0;
    while (pos < current_version_offset) : (pos += 2) {
        if (pos + 2 > current_version_offset) return false;
        if (readU16(versions[pos..]) == version) return true;
    }
    return false;
}

fn alpnProtocolSeenBefore(protocols: []const u8, current_entry_offset: usize, protocol: []const u8) bool {
    var pos: usize = 0;
    while (pos < current_entry_offset) {
        if (pos + 1 > current_entry_offset) return false;
        const len = protocols[pos];
        pos += 1;
        if (len == 0 or pos + len > current_entry_offset) return false;
        if (std.mem.eql(u8, protocols[pos..][0..len], protocol)) return true;
        pos += len;
    }
    return false;
}

fn localAlpnProtocolSeenBefore(protocols: []const []const u8, current_index: usize, protocol: []const u8) bool {
    var index: usize = 0;
    while (index < current_index) : (index += 1) {
        if (std.mem.eql(u8, protocols[index], protocol)) return true;
    }
    return false;
}

fn clientHelloSupportedGroupsContains(extensions: []const u8, group: u16) ?bool {
    var pos: usize = 0;
    while (pos < extensions.len) {
        if (pos + 4 > extensions.len) return null;
        const ext_type = readU16(extensions[pos..]);
        const ext_len = readU16(extensions[pos + 2 ..]);
        pos += 4;
        if (pos + ext_len > extensions.len) return null;
        const ext = extensions[pos .. pos + ext_len];
        pos += ext_len;
        if (ext_type != @backingInt(ExtType.supported_groups)) continue;
        if (ext_len < 2) return null;
        const groups_len = readU16(ext[0..2]);
        if (groups_len == 0 or groups_len != ext_len - 2 or groups_len % 2 != 0) return null;
        var group_pos: usize = 2;
        while (group_pos + 2 <= ext_len) : (group_pos += 2) {
            if (readU16(ext[group_pos..]) == group) return true;
        }
        return false;
    }
    return null;
}

fn clientHelloSupportedGroupIndex(extensions: []const u8, group: u16) ?usize {
    var pos: usize = 0;
    while (pos < extensions.len) {
        if (pos + 4 > extensions.len) return null;
        const ext_type = readU16(extensions[pos..]);
        const ext_len = readU16(extensions[pos + 2 ..]);
        pos += 4;
        if (pos + ext_len > extensions.len) return null;
        const ext = extensions[pos .. pos + ext_len];
        pos += ext_len;
        if (ext_type != @backingInt(ExtType.supported_groups)) continue;
        if (ext_len < 2) return null;
        const groups_len = readU16(ext[0..2]);
        if (groups_len == 0 or groups_len != ext_len - 2 or groups_len % 2 != 0) return null;
        var group_pos: usize = 2;
        var index: usize = 0;
        while (group_pos + 2 <= ext_len) : ({
            group_pos += 2;
            index += 1;
        }) {
            if (readU16(ext[group_pos..]) == group) return index;
        }
        return null;
    }
    return null;
}

// ─── Write helpers ───────────────────────────────────────────────────

fn writeU16(buf: []u8, val: u16) void {
    std.mem.writeInt(u16, buf[0..2], val, .big);
}

fn writeU32(buf: []u8, val: u32) void {
    std.mem.writeInt(u32, buf[0..4], val, .big);
}

fn writeExtHeader(buf: []u8, pos: usize, ext_type: u16, ext_len: usize) usize {
    writeU16(buf[pos..], ext_type);
    writeU16(buf[pos + 2 ..], @intCast(ext_len));
    return pos + 4;
}

// ─── Handshake state machine ─────────────────────────────────────────

const HandshakeState = enum {
    client_start,
    client_wait_server_hello,
    client_wait_encrypted_extensions,
    client_wait_certificate_or_request,
    client_wait_certificate,
    client_wait_certificate_verify,
    client_wait_finished,
    client_send_certificate,
    client_send_certificate_verify,
    client_send_finished,
    server_wait_client_hello,
    server_send_server_hello,
    server_send_encrypted_extensions,
    server_send_certificate_request,
    server_send_certificate,
    server_send_certificate_verify,
    server_send_finished,
    server_wait_client_certificate,
    server_wait_client_certificate_verify,
    server_wait_client_finished,
    connected,
};

/// Pure Zig TLS 1.3 handshake state machine for QUIC (RFC 8446 + RFC 9001).
pub const Tls13Handshake = struct {
    state: HandshakeState,
    is_server: bool,
    transcript: TranscriptHash,
    key_schedule: KeySchedule,
    config: TlsConfig,

    // Ephemeral key exchange
    x25519_secret: [32]u8 = undefined,
    x25519_public: [32]u8 = undefined,
    peer_x25519_public: [32]u8 = undefined,
    p256_secret: [32]u8 = undefined,
    p256_public: [65]u8 = undefined,
    peer_p256_public: [65]u8 = undefined,
    peer_p384_public: P384 = undefined,
    negotiated_group: u16 = group_x25519,
    peer_session_id: [32]u8 = @as([32]u8, @splat(0)),
    peer_session_id_len: u8 = 0,

    // Output buffer (ClientHello / server flights)
    out_buf: [16384]u8 = undefined,
    out_len: usize = 0,

    // Input buffer (incoming handshake messages)
    in_buf: [16384]u8 = undefined,
    in_len: usize = 0,
    in_offset: usize = 0,
    input_overflow: bool = false,

    // Client random (for SSLKEYLOGFILE and ServerHello matching)
    client_random: [32]u8 = undefined,
    client_random_available: bool = false,
    // Server random (server side only; written into ServerHello)
    server_random: [32]u8 = undefined,
    server_random_available: bool = false,

    // Negotiated ALPN
    negotiated_alpn: [256]u8 = undefined,
    negotiated_alpn_len: usize = 0,
    // Negotiated cipher suite (0x1301 = AES-128-GCM, 0x1303 = ChaCha20-Poly1305)
    negotiated_cipher_suite: u16 = cipher_aes_128_gcm_sha256,

    // Server-side: SNI host_name offered by the client.
    client_sni: [256]u8 = undefined,
    client_sni_len: usize = 0,

    // Pending key installation flags
    pending_install_handshake: bool = false,
    pending_install_app: bool = false,

    // Pre-encoded QUIC transport parameters
    tp_encoded: [1024]u8 = undefined,
    tp_encoded_len: usize = 0,
    local_tp_too_large: bool = false,

    // Peer QUIC transport parameters (parsed from EncryptedExtensions)
    peer_tp: [1024]u8 = undefined,
    peer_tp_len: usize = 0,
    peer_tp_available: bool = false,

    // Server certificate (first in chain, DER) — verified via verifyServerCertificate
    server_cert: [4096]u8 = undefined,
    server_cert_len: usize = 0,

    // Server-side retained leaf from a required client Certificate.
    client_cert: [4096]u8 = undefined,
    client_cert_len: usize = 0,

    // CertificateVerify signature — verified via verifyCertificateVerify
    cert_verify_scheme: u16 = 0,
    cert_verify_sig: [1024]u8 = undefined,
    cert_verify_sig_len: usize = 0,

    // Resumption PSK derived from a post-handshake NewSessionTicket (client
    // side). Seeds `KeySchedule.initWithPsk` for a future resumed session.
    resumption_psk: ?[secret_len]u8 = null,

    // True when the client was initialized with a resumption PSK, enabling
    // pre_shared_key resumption in the ClientHello.
    has_psk: bool = false,
    psk_selected: bool = false,
    psk_selected_identity: u16 = 0,

    // Session ticket from a post-handshake NewSessionTicket (client side).
    // Carried in the pre_shared_key extension of a resumed ClientHello.
    session_ticket: [4096]u8 = undefined,
    session_ticket_len: usize = 0,
    session_ticket_age_add: u32 = 0,
    session_ticket_allows_early_data: bool = false,

    // Server-side: a PSK configured out-of-band (extern_psk or a restored
    // resumption_psk) used to accept a resumed client's 0-RTT. When present,
    // the server seeds `KeySchedule.initWithPsk` so it can derive the same
    // client early traffic secret the client used to protect early data.
    server_psk: ?[secret_len]u8 = null,
    server_psk_identity: [4096]u8 = undefined,
    server_psk_identity_len: usize = 0,
    server_psk_ticket_age_add: ?u32 = null,
    server_psk_max_ticket_age_ms: ?u32 = null,

    // Server-side: the client early traffic secret derived over the
    // ClientHello transcript once a matching PSK is in place. This is the
    // peer (receive) 0-RTT secret for the server.
    server_early_traffic_secret: [secret_len]u8 = undefined,
    server_early_traffic_secret_derived: bool = false,
    server_accepts_early_data: bool = false,

    // Server-side: the psk_identity offered by the client in its
    // pre_shared_key extension (parsed but not yet validated against a
    // ticket store). `peer_offered_psk` is set whenever the extension is
    // present; `peer_offered_early_data` tracks the early_data extension.
    peer_psk_identity: [4096]u8 = undefined,
    peer_psk_identity_len: usize = 0,
    peer_psk_obfuscated_ticket_age: u32 = 0,
    peer_psk_binder: [32]u8 = undefined,
    peer_offered_psk: bool = false,
    peer_offered_early_data: bool = false,

    // Server-side: the byte offset of the client's psk_binder within the
    // ClientHello handshake message (used to recompute the truncated
    // transcript hash for binder verification), and the verification result.
    peer_psk_binder_msg_offset: usize = 0,
    peer_psk_binder_valid: bool = false,

    // Server-side: whether a post-handshake NewSessionTicket has been emitted
    // for this connection (one-shot, so pump does not regenerate it).
    nst_sent: bool = false,

    // Client-side: whether the current ClientHello offered PSK, and whether
    // EncryptedExtensions carried the server's 0-RTT acceptance decision.
    client_offered_psk: bool = false,
    client_offered_early_data: bool = false,
    server_encrypted_extensions_processed: bool = false,
    server_accepted_early_data: bool = false,

    // Client-side marker set only after a syntactically valid server
    // CertificateRequest has selected one of this client's signing schemes.
    client_auth_requested: bool = false,

    /// Return the negotiated TLS cipher suite (0x1301 = AES-128-GCM, 0x1303 = ChaCha20-Poly1305).
    pub fn negotiatedCipherSuite(self: *const Tls13Handshake) u16 {
        return self.negotiated_cipher_suite;
    }

    /// Initialize as a TLS 1.3 client.
    pub fn initClient(config: TlsConfig, transport_params: []const u8) Tls13Handshake {
        var self: Tls13Handshake = undefined;
        self.state = .client_start;
        self.is_server = false;
        self.transcript = TranscriptHash.init();
        self.key_schedule = KeySchedule.init();
        self.config = config;
        self.out_len = 0;
        self.in_len = 0;
        self.in_offset = 0;
        self.input_overflow = false;
        self.pending_install_handshake = false;
        self.pending_install_app = false;
        self.client_random_available = false;
        self.server_random_available = false;
        self.negotiated_alpn_len = 0;
        self.client_sni_len = 0;
        self.peer_tp_len = 0;
        self.peer_tp_available = false;
        self.server_cert_len = 0;
        self.peer_session_id_len = 0;
        self.peer_session_id = @as([32]u8, @splat(0));
        self.client_cert_len = 0;
        self.cert_verify_scheme = 0;
        self.cert_verify_sig_len = 0;
        self.resumption_psk = null;
        self.has_psk = false;
        self.psk_selected = false;
        self.psk_selected_identity = 0;
        self.session_ticket_len = 0;
        self.session_ticket_age_add = 0;
        self.session_ticket_allows_early_data = false;
        self.server_psk = null;
        self.server_psk_identity_len = 0;
        self.server_psk_ticket_age_add = null;
        self.server_psk_max_ticket_age_ms = null;
        self.peer_psk_identity_len = 0;
        self.peer_psk_obfuscated_ticket_age = 0;
        self.peer_offered_psk = false;
        self.peer_offered_early_data = false;
        self.server_early_traffic_secret_derived = false;
        self.server_accepts_early_data = false;
        self.peer_psk_binder_valid = false;
        self.nst_sent = false;
        self.client_offered_psk = false;
        self.client_offered_early_data = false;
        self.server_encrypted_extensions_processed = false;
        self.server_accepted_early_data = false;
        self.client_auth_requested = false;

        // Copy pre-encoded transport parameters. Oversized local bytes cannot
        // be represented without changing the wire value, so defer failure to
        // the message-building step instead of truncating.
        self.local_tp_too_large = transport_params.len > self.tp_encoded.len;
        const tp_len = if (self.local_tp_too_large) 0 else transport_params.len;
        @memcpy(self.tp_encoded[0..tp_len], transport_params[0..tp_len]);
        self.tp_encoded_len = tp_len;

        // Generate key pairs for both supported groups.
        self.x25519_public = generateX25519KeyPair(&self.x25519_secret);
        self.p256_public = generateP256KeyPair(&self.p256_secret);

        return self;
    }

    /// Initialize as a TLS 1.3 client with a resumption PSK (RFC 8446 §7.1
    /// + §8.1). The PSK seeds the key schedule via `initWithPsk`; a resumed
    /// ClientHello only offers 0-RTT when the stored ticket carried QUIC's
    /// RFC 9001 early_data sentinel.
    pub fn initClientWithPsk(config: TlsConfig, transport_params: []const u8, psk: [secret_len]u8) Tls13Handshake {
        var self = initClient(config, transport_params);
        self.key_schedule = KeySchedule.initWithPsk(psk);
        self.has_psk = true;
        return self;
    }

    /// Initialize as a TLS 1.3 server. `transport_params` is the server's
    /// pre-encoded QUIC transport parameters to carry in EncryptedExtensions.
    pub fn initServer(config: TlsConfig, transport_params: []const u8) Tls13Handshake {
        var self: Tls13Handshake = undefined;
        self.state = .server_wait_client_hello;
        self.is_server = true;
        self.transcript = TranscriptHash.init();
        self.key_schedule = KeySchedule.init();
        self.config = config;
        self.out_len = 0;
        self.in_len = 0;
        self.in_offset = 0;
        self.input_overflow = false;
        self.pending_install_handshake = false;
        self.pending_install_app = false;
        self.client_random_available = false;
        self.server_random_available = false;
        self.negotiated_alpn_len = 0;
        self.client_sni_len = 0;
        self.peer_tp_len = 0;
        self.peer_tp_available = false;
        self.server_cert_len = 0;
        self.peer_session_id_len = 0;
        self.peer_session_id = @as([32]u8, @splat(0));
        self.client_cert_len = 0;
        self.cert_verify_scheme = 0;
        self.cert_verify_sig_len = 0;
        self.resumption_psk = null;
        self.has_psk = false;
        self.psk_selected = false;
        self.psk_selected_identity = 0;
        self.session_ticket_len = 0;
        self.session_ticket_age_add = 0;
        self.session_ticket_allows_early_data = false;
        self.server_psk = null;
        self.server_psk_identity_len = 0;
        self.server_psk_ticket_age_add = null;
        self.server_psk_max_ticket_age_ms = null;
        self.peer_psk_identity_len = 0;
        self.peer_psk_obfuscated_ticket_age = 0;
        self.peer_offered_psk = false;
        self.peer_offered_early_data = false;
        self.server_early_traffic_secret_derived = false;
        self.server_accepts_early_data = false;
        self.peer_psk_binder_valid = false;
        self.nst_sent = false;
        self.client_offered_psk = false;
        self.client_offered_early_data = false;
        self.server_encrypted_extensions_processed = false;
        self.server_accepted_early_data = false;
        self.client_auth_requested = false;

        // Copy pre-encoded transport parameters (sent in EncryptedExtensions).
        // Oversized local bytes cannot be represented without changing the
        // wire value, so defer failure to the message-building step.
        self.local_tp_too_large = transport_params.len > self.tp_encoded.len;
        const tp_len = if (self.local_tp_too_large) 0 else transport_params.len;
        @memcpy(self.tp_encoded[0..tp_len], transport_params[0..tp_len]);
        self.tp_encoded_len = tp_len;

        // The server generates a P-384 key pair on demand in serverBuildServerHello.
        self.x25519_public = generateX25519KeyPair(&self.x25519_secret);

        return self;
    }

    /// Initialize as a TLS 1.3 server configured with a PSK for accepting a
    /// resumed client's 0-RTT early data. The PSK must match the one the
    /// client used (extern_psk or a restored resumption_psk); the server
    /// derives the client early traffic secret from it once the ClientHello
    /// arrives.
    pub fn initServerWithPsk(config: TlsConfig, transport_params: []const u8, psk: [secret_len]u8) Tls13Handshake {
        var self = initServer(config, transport_params);
        self.server_psk = psk;
        self.key_schedule = KeySchedule.initWithPsk(psk);
        return self;
    }

    /// Restrict server-side PSK selection to one ticket identity. Without this
    /// optional binding, `initServerWithPsk` preserves the external-PSK
    /// behavior and accepts any identity whose binder verifies against the PSK.
    pub fn setServerPskIdentity(self: *Tls13Handshake, identity: []const u8) HandshakeError!void {
        if (identity.len == 0 or identity.len > self.server_psk_identity.len) return error.DecodeError;
        @memcpy(self.server_psk_identity[0..identity.len], identity);
        self.server_psk_identity_len = identity.len;
    }

    /// Restrict server-side PSK selection to tickets whose obfuscated age is
    /// within `max_age_ms` after removing the stored `ticket_age_add`.
    pub fn setServerPskTicketAgePolicy(
        self: *Tls13Handshake,
        ticket_age_add: u32,
        max_age_ms: u32,
    ) HandshakeError!void {
        if (max_age_ms == 0) return error.DecodeError;
        self.server_psk_ticket_age_add = ticket_age_add;
        self.server_psk_max_ticket_age_ms = max_age_ms;
    }

    pub fn provideData(self: *Tls13Handshake, data: []const u8) void {
        if (self.input_overflow) return;
        if (self.in_offset > 0) {
            const remaining = self.in_len - self.in_offset;
            if (remaining > 0) {
                std.mem.copyForwards(u8, self.in_buf[0..remaining], self.in_buf[self.in_offset..self.in_len]);
            }
            self.in_len = remaining;
            self.in_offset = 0;
        }
        const available = self.in_buf.len - self.in_len;
        if (data.len > available) {
            self.input_overflow = true;
            return;
        }
        @memcpy(self.in_buf[self.in_len..][0..data.len], data);
        self.in_len += data.len;
    }

    /// Read one handshake message from the input buffer.
    /// Returns null if not enough data is available.
    fn readHandshakeMsg(self: *Tls13Handshake) HandshakeError!?[]const u8 {
        const available = self.in_len - self.in_offset;
        if (available < 4) return null;
        const msg_len = (@as(usize, self.in_buf[self.in_offset + 1]) << 16) |
            (@as(usize, self.in_buf[self.in_offset + 2]) << 8) |
            @as(usize, self.in_buf[self.in_offset + 3]);
        const total = 4 + msg_len;
        if (total > self.in_buf.len) return error.DecodeError;
        if (available < total) return null;
        const msg = self.in_buf[self.in_offset..][0..total];
        self.in_offset += total;
        return msg;
    }

    /// Step the handshake state machine. Returns an action for the caller.
    pub fn step(self: *Tls13Handshake) HandshakeError!Action {
        if (self.input_overflow) return error.DecodeError;
        if (self.pending_install_handshake) {
            self.pending_install_handshake = false;
            // Local = this endpoint's write secret; peer = remote's write secret.
            const local = KeySchedule.deriveQuicKeys(if (self.is_server)
                self.key_schedule.server_handshake_traffic_secret
            else
                self.key_schedule.client_handshake_traffic_secret);
            const peer = KeySchedule.deriveQuicKeys(if (self.is_server)
                self.key_schedule.client_handshake_traffic_secret
            else
                self.key_schedule.server_handshake_traffic_secret);
            return Action{ .install_keys = .{
                .level = .handshake,
                .open = .{ .key = peer.key, .iv = peer.iv, .hp = peer.hp },
                .seal = .{ .key = local.key, .iv = local.iv, .hp = local.hp },
            } };
        }
        if (self.pending_install_app) {
            self.pending_install_app = false;
            const local = KeySchedule.deriveQuicKeys(if (self.is_server)
                self.key_schedule.server_app_traffic_secret
            else
                self.key_schedule.client_app_traffic_secret);
            const peer = KeySchedule.deriveQuicKeys(if (self.is_server)
                self.key_schedule.client_app_traffic_secret
            else
                self.key_schedule.server_app_traffic_secret);
            return Action{ .install_keys = .{
                .level = .application,
                .open = .{ .key = peer.key, .iv = peer.iv, .hp = peer.hp },
                .seal = .{ .key = local.key, .iv = local.iv, .hp = local.hp },
            } };
        }

        switch (self.state) {
            .client_start => return self.clientBuildHello(),
            .client_wait_server_hello => return self.clientProcessServerHello(),
            .client_wait_encrypted_extensions => return self.clientProcessEncryptedExtensions(),
            .client_wait_certificate_or_request => return self.clientProcessCertificateOrRequest(),
            .client_wait_certificate => return self.clientProcessCertificate(),
            .client_wait_certificate_verify => return self.clientProcessCertificateVerify(),
            .client_wait_finished => return self.clientProcessServerFinished(),
            .client_send_certificate => return self.clientBuildCertificate(),
            .client_send_certificate_verify => return self.clientBuildCertificateVerify(),
            .client_send_finished => return self.clientSendFinished(),
            .server_wait_client_hello => return self.serverProcessClientHello() catch |err| {
                std.log.info("TLS serverProcessClientHello error: {}", .{err});
                return err;
            },
            .server_send_server_hello => return self.serverBuildServerHello(),
            .server_send_encrypted_extensions => return self.serverBuildEncryptedExtensions(),
            .server_send_certificate_request => return self.serverBuildCertificateRequest(),
            .server_send_certificate => return self.serverBuildCertificate(),
            .server_send_certificate_verify => return self.serverBuildCertificateVerify(),
            .server_send_finished => return self.serverBuildFinished(),
            .server_wait_client_certificate => return self.serverProcessClientCertificate(),
            .server_wait_client_certificate_verify => return self.serverProcessClientCertificateVerify(),
            .server_wait_client_finished => return self.serverProcessClientFinished(),
            .connected => return .complete,
        }
    }

    pub fn isComplete(self: *const Tls13Handshake) bool {
        return self.state == .connected;
    }

    /// Process a post-handshake NewSessionTicket message (client side, after
    /// the handshake is complete). Derives the resumption PSK from the
    /// resumption master secret and the ticket nonce, and stores it for a
    /// future resumed session. QUIC 0-RTT is enabled only when the ticket
    /// carries the RFC 9001 early_data sentinel.
    pub fn clientProcessNewSessionTicket(self: *Tls13Handshake, msg: []const u8) HandshakeError!void {
        if (self.is_server) return error.UnexpectedMessage;
        if (self.state != .connected) return error.UnexpectedMessage;
        if (!self.key_schedule.app_secret_derived) return error.UnexpectedMessage;
        const nst = try parseNewSessionTicket(msg);
        if (nst.ticket.len > self.session_ticket.len) return error.DecodeError;
        if (nst.ticket_lifetime == 0) {
            if (self.session_ticket_len == nst.ticket.len and
                std.mem.eql(u8, self.session_ticket[0..self.session_ticket_len], nst.ticket))
            {
                self.resumption_psk = null;
                self.session_ticket_len = 0;
                self.session_ticket_age_add = 0;
                self.session_ticket_allows_early_data = false;
            }
            return;
        }
        if (nst.ticket_lifetime > max_new_session_ticket_lifetime_sec) return;
        const rms = self.key_schedule.deriveResumptionMasterSecret(self.transcript.current());
        const resumption_psk = KeySchedule.derivePskFromTicket(rms, nst.ticket_nonce);
        const ticket_len = nst.ticket.len;
        @memcpy(self.session_ticket[0..ticket_len], nst.ticket[0..ticket_len]);
        self.resumption_psk = resumption_psk;
        self.session_ticket_len = ticket_len;
        self.session_ticket_age_add = nst.ticket_age_add;
        self.session_ticket_allows_early_data = nst.allows_quic_0rtt;
    }

    /// Process buffered post-handshake messages (client side, after the
    /// handshake is complete). Currently handles NewSessionTicket to derive
    /// and store the resumption PSK. Unsupported post-handshake message types
    /// are rejected instead of being silently ignored.
    pub fn clientProcessPostHandshake(self: *Tls13Handshake) HandshakeError!void {
        if (self.is_server) return;
        if (self.state != .connected) return;
        if (self.input_overflow) return error.DecodeError;
        while (try self.readHandshakeMsg()) |msg| {
            if (msg.len > 0 and msg[0] == @backingInt(HandshakeType.new_session_ticket)) {
                try self.clientProcessNewSessionTicket(msg);
            } else {
                return error.UnexpectedMessage;
            }
        }
    }

    /// Build a ClientHello message with ALPN, SNI, key_share, and QUIC
    /// transport parameters extensions (RFC 8446 §4.1.2 + RFC 9001 §8).
    fn clientBuildHello(self: *Tls13Handshake) HandshakeError!Action {
        if (self.local_tp_too_large) return error.DecodeError;
        var staged_client_random: [32]u8 = undefined;
        secureRandomBytes(&staged_client_random);

        const buf = &self.out_buf;
        var pos: usize = 4; // reserve type + 3-byte length

        // legacy_version = 0x0303
        buf[pos] = 0x03;
        buf[pos + 1] = 0x03;
        pos += 2;

        // random
        @memcpy(buf[pos..][0..32], &staged_client_random);
        pos += 32;

        // session_id: empty (RFC 9001 §4.1 — QUIC uses empty session ID)
        buf[pos] = 0;
        pos += 1;

        // cipher_suites: offer AES-128-GCM (and ChaCha20 if prefer_chacha20)
        const cs_count: usize = if (self.config.prefer_chacha20) 2 else 1;
        writeU16(buf[pos..], @intCast(cs_count * 2));
        pos += 2;
        writeU16(buf[pos..], cipher_aes_128_gcm_sha256);
        pos += 2;
        if (self.config.prefer_chacha20) {
            writeU16(buf[pos..], cipher_chacha20_poly1305_sha256);
            pos += 2;
        }

        // compression_methods: null
        buf[pos] = 1;
        pos += 1;
        buf[pos] = 0;
        pos += 1;

        // ─── Extensions ───────────────────────────────────────────
        const ext_start = pos;
        pos += 2; // extensions length placeholder

        // supported_versions (TLS 1.3)
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.supported_versions), 3);
        buf[pos] = 2;
        pos += 1;
        writeU16(buf[pos..], version_tls_1_3);
        pos += 2;

        // key_share (X25519 + P-256)
        const x25519_share_len = 2 + 2 + 32;
        const p256_share_len = 2 + 2 + 65;
        const total_shares_len = x25519_share_len + p256_share_len;
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.key_share), 2 + total_shares_len);
        writeU16(buf[pos..], @intCast(total_shares_len));
        pos += 2;
        // X25519 share
        writeU16(buf[pos..], group_x25519);
        pos += 2;
        writeU16(buf[pos..], 32);
        pos += 2;
        @memcpy(buf[pos..][0..32], &self.x25519_public);
        pos += 32;
        // P-256 share (uncompressed SEC1: 0x04 + X + Y = 65 bytes)
        writeU16(buf[pos..], group_secp256r1);
        pos += 2;
        writeU16(buf[pos..], 65);
        pos += 2;
        @memcpy(buf[pos..][0..65], &self.p256_public);
        pos += 65;

        // signature_algorithms
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.signature_algorithms), 2 + 8);
        writeU16(buf[pos..], 8);
        pos += 2;
        writeU16(buf[pos..], sig_ecdsa_secp256r1_sha256);
        pos += 2;
        writeU16(buf[pos..], sig_ecdsa_secp384r1_sha384);
        pos += 2;
        writeU16(buf[pos..], sig_ed25519);
        pos += 2;
        writeU16(buf[pos..], sig_rsa_pss_rsae_sha256);
        pos += 2;

        // supported_groups (X25519 + secp256r1)
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.supported_groups), 2 + 4);
        writeU16(buf[pos..], 4);
        pos += 2;
        writeU16(buf[pos..], group_x25519);
        pos += 2;
        writeU16(buf[pos..], group_secp256r1);
        pos += 2;

        // SNI (server_name)
        if (self.config.server_name) |sni| {
            if (sni.len == 0 or sni.len > std.math.maxInt(u16) - 5) return error.DecodeError;
            const sni_ext_len = 2 + 1 + 2 + sni.len;
            if (pos + 4 + sni_ext_len > buf.len) return error.DecodeError;
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.server_name), sni_ext_len);
            writeU16(buf[pos..], @intCast(1 + 2 + sni.len));
            pos += 2;
            buf[pos] = 0; // host_name type
            pos += 1;
            writeU16(buf[pos..], @intCast(sni.len));
            pos += 2;
            @memcpy(buf[pos..][0..sni.len], sni);
            pos += sni.len;
        }

        // ALPN
        if (self.config.alpn.len > 0) {
            var alpn_total: usize = 0;
            for (self.config.alpn, 0..) |proto, index| {
                if (proto.len == 0 or proto.len > std.math.maxInt(u8)) return error.DecodeError;
                if (localAlpnProtocolSeenBefore(self.config.alpn, index, proto)) return error.DecodeError;
                alpn_total = std.math.add(usize, alpn_total, 1 + proto.len) catch return error.DecodeError;
                if (alpn_total > std.math.maxInt(u16) - 2) return error.DecodeError;
            }
            if (pos + 4 + 2 + alpn_total > buf.len) return error.DecodeError;
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.alpn), 2 + alpn_total);
            writeU16(buf[pos..], @intCast(alpn_total));
            pos += 2;
            for (self.config.alpn) |proto| {
                buf[pos] = @intCast(proto.len);
                pos += 1;
                @memcpy(buf[pos..][0..proto.len], proto);
                pos += proto.len;
            }
        }

        // QUIC transport parameters are mandatory in QUIC TLS, even when the
        // encoded parameter list is empty (RFC 9001 §8).
        if (pos + 4 + self.tp_encoded_len > buf.len) return error.DecodeError;
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.quic_transport_parameters), self.tp_encoded_len);
        @memcpy(buf[pos..][0..self.tp_encoded_len], self.tp_encoded[0..self.tp_encoded_len]);
        pos += self.tp_encoded_len;

        // psk_key_exchange_modes
        if (pos + 4 + 2 > buf.len) return error.DecodeError;
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.psk_key_exchange_modes), 2);
        buf[pos] = 1;
        pos += 1;
        buf[pos] = 0x01; // psk_dhe_ke
        pos += 1;

        // early_data (RFC 8446 §4.2.10) -- empty extension signals 0-RTT
        // intent. Must precede pre_shared_key.
        const offer_early_data = self.has_psk and self.session_ticket_len > 0 and self.session_ticket_allows_early_data;
        if (offer_early_data) {
            if (pos + 4 > buf.len) return error.DecodeError;
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.early_data), 0);
        }

        // pre_shared_key (MUST be last; RFC 8446 §4.2.11) when a resumption
        // PSK + ticket are available. The binder is computed over the
        // ClientHello transcript truncated at the binder list.
        if (self.has_psk and self.session_ticket_len > 0) {
            const ticket_len = self.session_ticket_len;
            if (ticket_len > self.session_ticket.len) return error.DecodeError;
            const identity_len = std.math.add(usize, 2 + 4, ticket_len) catch return error.DecodeError;
            const identities_len = identity_len;
            const binder_len: usize = 32;
            const binders_len = 1 + binder_len;
            const psk_ext_data_len = 2 + identities_len + 2 + binders_len;
            if (psk_ext_data_len > std.math.maxInt(u16)) return error.DecodeError;
            if (pos + 4 + psk_ext_data_len > buf.len) return error.DecodeError;
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.pre_shared_key), psk_ext_data_len);
            // identities
            writeU16(buf[pos..], @intCast(identities_len));
            pos += 2;
            writeU16(buf[pos..], @intCast(ticket_len));
            pos += 2;
            @memcpy(buf[pos..][0..ticket_len], self.session_ticket[0..ticket_len]);
            pos += ticket_len;
            // obfuscated_ticket_age = ticket age (0 in this caller-clock-free
            // skeleton) plus the server-provided ticket_age_add modulo 2^32.
            writeU32(buf[pos..], self.session_ticket_age_add);
            pos += 4;
            // binders
            writeU16(buf[pos..], @intCast(binders_len));
            pos += 2;
            buf[pos] = @intCast(binder_len);
            pos += 1;
            const binder_offset = pos;
            @memset(buf[pos..][0..binder_len], 0);
            pos += binder_len;

            // Fill in extensions length + handshake header BEFORE the
            // transcript update, so the binder is computed over the real
            // header/lengths (matching what the server hashes).
            self.out_len = pos;
            const ext_len = pos - ext_start - 2;
            writeU16(buf[ext_start..], @intCast(ext_len));
            const msg_len = pos - 4;
            buf[0] = @backingInt(HandshakeType.client_hello);
            buf[1] = @intCast((msg_len >> 16) & 0xFF);
            buf[2] = @intCast((msg_len >> 8) & 0xFF);
            buf[3] = @intCast(msg_len & 0xFF);

            // Binder = computeFinishedVerifyData(binder_key, transcript hash
            // truncated at the binder list, i.e. up to and including the
            // binder_len byte, excluding the binder bytes).
            self.transcript.update(buf[0..binder_offset]);
            const th = self.transcript.current();
            const binder_key = self.key_schedule.deriveBinderKey();
            const binder = KeySchedule.computeFinishedVerifyData(binder_key, th);
            @memcpy(buf[binder_offset..][0..binder_len], &binder);
            self.transcript.update(buf[binder_offset..][0..binder_len]);

            self.client_random = staged_client_random;
            self.client_random_available = true;
            self.client_offered_psk = true;
            self.client_offered_early_data = offer_early_data;
            self.state = .client_wait_server_hello;
            return Action{ .send_data = .{
                .level = .initial,
                .data = self.out_buf[0..self.out_len],
            } };
        }

        // Fill in extensions length
        const ext_len = pos - ext_start - 2;
        writeU16(buf[ext_start..], @intCast(ext_len));

        // Fill in handshake header: type + 3-byte length
        const msg_len = pos - 4;
        buf[0] = @backingInt(HandshakeType.client_hello);
        buf[1] = @intCast((msg_len >> 16) & 0xFF);
        buf[2] = @intCast((msg_len >> 8) & 0xFF);
        buf[3] = @intCast(msg_len & 0xFF);

        self.out_len = pos;
        self.transcript.update(buf[0..pos]);
        self.client_random = staged_client_random;
        self.client_random_available = true;
        self.client_offered_psk = false;
        self.client_offered_early_data = false;
        self.state = .client_wait_server_hello;

        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    /// Parse a ServerHello, complete the X25519 key exchange, and derive
    /// handshake traffic secrets (RFC 8446 §4.1.3 + §7.1).
    fn clientProcessServerHello(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.server_hello)) return error.UnexpectedMessage;

        var pos: usize = 4;
        // legacy_version (0x0303)
        if (pos + 2 > msg.len) return error.DecodeError;
        if (readU16(msg[pos..]) != legacy_version_tls_1_2) return error.UnsupportedVersion;
        pos += 2;
        // random (32 bytes). HelloRetryRequest reuses ServerHello with a
        // fixed random sentinel; this minimal QUIC TLS path has no HRR state
        // machine yet, so reject before transcript/key-schedule progress.
        if (pos + 32 > msg.len) return error.DecodeError;
        // Stage the peer random until the full ServerHello validates; a later
        // cipher-suite, compression, extension, or key-share failure must not
        // advance transcript/key schedule state.
        const parsed_server_random = msg[pos..][0..32].*;
        if (std.mem.eql(u8, &parsed_server_random, &hello_retry_request_random)) return error.DecodeError;
        if (self.client_random_available and std.mem.eql(u8, &parsed_server_random, &self.client_random)) {
            return error.DecodeError;
        }
        pos += 32;
        // legacy_session_id_echo
        if (pos + 1 > msg.len) return error.DecodeError;
        const sid_len = msg[pos];
        pos += 1;
        if (sid_len != 0) return error.DecodeError;
        if (pos + sid_len > msg.len) return error.DecodeError;
        pos += sid_len;
        // cipher_suite (AES-128-GCM or ChaCha20-Poly1305)
        if (pos + 2 > msg.len) return error.DecodeError;
        const selected_cipher = readU16(msg[pos..]);
        if (selected_cipher != cipher_aes_128_gcm_sha256 and selected_cipher != cipher_chacha20_poly1305_sha256) return error.DecodeError;
        self.negotiated_cipher_suite = selected_cipher;
        pos += 2;
        // legacy_compression_method (null)
        if (pos + 1 > msg.len) return error.DecodeError;
        if (msg[pos] != 0) return error.DecodeError;
        pos += 1;
        // extensions
        if (pos + 2 > msg.len) return error.DecodeError;
        const ext_total = readU16(msg[pos..]);
        pos += 2;
        if (pos + ext_total != msg.len) return error.DecodeError;
        const ext_start = pos;
        const ext_end = pos + ext_total;

        var have_version = false;
        var have_key_share = false;
        var selected_psk = false;
        var parsed_peer_x25519_public: [32]u8 = undefined;
        var parsed_peer_p256_public: [65]u8 = undefined;
        var parsed_negotiated_group: u16 = 0;
        var seen_known_extensions: u16 = 0;
        while (pos < ext_end) {
            if (pos + 4 > ext_end) return error.DecodeError;
            const header_offset = pos;
            const et = readU16(msg[pos..]);
            const el = readU16(msg[pos + 2 ..]);
            pos += 4;
            if (pos + el > ext_end) return error.DecodeError;
            const ext = msg[pos .. pos + el];
            pos += el;
            if (extensionTypeSeenBefore(msg[ext_start..ext_end], header_offset - ext_start, et)) {
                return error.DecodeError;
            }
            if (serverHelloKnownExtensionBit(et)) |bit| {
                const mask = @as(u16, 1) << bit;
                if (seen_known_extensions & mask != 0) return error.DecodeError;
                seen_known_extensions |= mask;
            }
            switch (et) {
                @backingInt(ExtType.supported_versions) => {
                    if (el != 2) return error.DecodeError;
                    if (readU16(ext[0..2]) != version_tls_1_3) return error.UnsupportedVersion;
                    have_version = true;
                },
                @backingInt(ExtType.key_share) => {
                    // ServerHello key_share: 2-byte group + 2-byte key length + key
                    if (el < 4) return error.DecodeError;
                    const selected_group = readU16(ext[0..2]);
                    const klen = readU16(ext[2..4]);
                    if (selected_group == group_x25519) {
                        if (klen != 32 or el != 4 + 32) return error.DecodeError;
                        @memcpy(&parsed_peer_x25519_public, ext[4..36]);
                        parsed_negotiated_group = group_x25519;
                        have_key_share = true;
                    } else if (selected_group == group_secp256r1) {
                        if (klen != 65 or el != 4 + 65) return error.DecodeError;
                        @memcpy(&parsed_peer_p256_public, ext[4..69]);
                        parsed_negotiated_group = group_secp256r1;
                        have_key_share = true;
                    } else return error.NoKeyShare;
                },
                @backingInt(ExtType.pre_shared_key) => {
                    // ServerHello pre_shared_key selects one offered identity
                    // by index. This implementation offers one identity only.
                    if (!self.client_offered_psk or !self.has_psk or self.session_ticket_len == 0) {
                        return error.DecodeError;
                    }
                    if (el != 2) return error.DecodeError;
                    if (readU16(ext[0..2]) != 0) return error.DecodeError;
                    selected_psk = true;
                },
                else => return error.DecodeError,
            }
        }

        if (!have_version) return error.MissingExtension;
        if (!have_key_share) return error.NoKeyShare;

        // ECDHE shared secret based on negotiated group.
        var shared: [32]u8 = undefined;
        if (parsed_negotiated_group == group_secp256r1) {
            const peer_point = P256.fromSec1(&parsed_peer_p256_public) catch return error.DecodeError;
            const shared_point = peer_point.mulPublic(self.p256_secret, .big) catch return error.DecodeError;
            const shared_uncompressed = shared_point.toUncompressedSec1();
            @memcpy(&shared, shared_uncompressed[1..33]);
        } else {
            // Reject an all-zero X25519 peer public key (weak-key check, RFC
            // 7748 §6.1). This also normalizes behavior across platforms whose
            // X25519 either rejects or accepts an all-zero public key.
            if (std.mem.allEqual(u8, &parsed_peer_x25519_public, 0)) return error.DecodeError;
            shared = X25519.scalarmult(self.x25519_secret, parsed_peer_x25519_public) catch return error.DecodeError;
        }
        // Reject an all-zero ECDHE shared secret (weak-key check, RFC 7748 §6.1).
        if (std.mem.allEqual(u8, &shared, 0)) return error.DecodeError;
        var next_key_schedule = self.key_schedule;
        if (!selected_psk and self.has_psk) {
            next_key_schedule = KeySchedule.init();
        }

        self.peer_x25519_public = parsed_peer_x25519_public;
        self.peer_p256_public = parsed_peer_p256_public;
        self.negotiated_group = parsed_negotiated_group;
        self.server_random = parsed_server_random;
        self.server_random_available = true;
        self.psk_selected = selected_psk;

        // The transcript includes ServerHello before deriving handshake secrets.
        self.transcript.update(msg);
        next_key_schedule.deriveHandshakeSecrets(&shared, self.transcript.current());
        self.key_schedule = next_key_schedule;

        self.pending_install_handshake = true;
        self.state = .client_wait_encrypted_extensions;
        return ._continue;
    }

    /// Parse EncryptedExtensions and capture the negotiated ALPN and peer
    /// QUIC transport parameters (RFC 8446 §4.3.1 + RFC 9001 §8).
    fn clientProcessEncryptedExtensions(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.encrypted_extensions)) return error.UnexpectedMessage;

        var pos: usize = 4;
        if (pos + 2 > msg.len) return error.DecodeError;
        const ext_total = readU16(msg[pos..]);
        pos += 2;
        if (pos + ext_total != msg.len) return error.DecodeError;
        const ext_start = pos;
        const ext_end = pos + ext_total;

        var have_alpn = false;
        var have_quic_transport_parameters = false;
        var selected_alpn: [256]u8 = undefined;
        var selected_alpn_len: usize = 0;
        var parsed_peer_tp: [1024]u8 = undefined;
        var parsed_peer_tp_len: usize = 0;
        var accepted_early_data = false;
        var seen_known_extensions: u16 = 0;
        while (pos < ext_end) {
            if (pos + 4 > ext_end) return error.DecodeError;
            const header_offset = pos;
            const et = readU16(msg[pos..]);
            const el = readU16(msg[pos + 2 ..]);
            pos += 4;
            if (pos + el > ext_end) return error.DecodeError;
            const ext = msg[pos .. pos + el];
            pos += el;
            if (extensionTypeSeenBefore(msg[ext_start..ext_end], header_offset - ext_start, et)) {
                return error.DecodeError;
            }
            if (encryptedExtensionsKnownExtensionBit(et)) |bit| {
                const mask = @as(u16, 1) << bit;
                if (seen_known_extensions & mask != 0) return error.DecodeError;
                seen_known_extensions |= mask;
            }
            switch (et) {
                @backingInt(ExtType.alpn) => {
                    // ALPN: 2-byte list length + (1-byte proto length + proto)
                    if (el < 3) return error.DecodeError;
                    const list_len = readU16(ext[0..2]);
                    if (list_len + 2 != el) return error.DecodeError;
                    const proto_len = ext[2];
                    if (proto_len == 0 or proto_len + 3 != el) return error.DecodeError;
                    const proto = ext[3 .. 3 + proto_len];
                    var offered = false;
                    for (self.config.alpn) |candidate| {
                        if (std.mem.eql(u8, proto, candidate)) {
                            offered = true;
                            break;
                        }
                    }
                    if (!offered) return error.NoApplicationProtocol;
                    selected_alpn_len = @min(proto_len, selected_alpn.len);
                    @memcpy(selected_alpn[0..selected_alpn_len], proto[0..selected_alpn_len]);
                    have_alpn = true;
                },
                @backingInt(ExtType.quic_transport_parameters) => {
                    if (el > parsed_peer_tp.len) return error.DecodeError;
                    parsed_peer_tp_len = el;
                    @memcpy(parsed_peer_tp[0..parsed_peer_tp_len], ext);
                    have_quic_transport_parameters = true;
                },
                @backingInt(ExtType.early_data) => {
                    if (el != 0) return error.DecodeError;
                    if (!self.psk_selected or
                        !self.has_psk or
                        self.session_ticket_len == 0 or
                        !self.session_ticket_allows_early_data or
                        !self.client_offered_early_data)
                    {
                        return error.DecodeError;
                    }
                    accepted_early_data = true;
                },
                @backingInt(ExtType.server_name) => {
                    // RFC 8446 §4.2: server echoes SNI acceptance; empty body.
                    if (self.config.server_name == null) return error.DecodeError;
                },
                @backingInt(ExtType.supported_groups) => {
                    // RFC 8446 §4.2.7: this list describes the server's
                    // preferences for future connections.
                    if (el < 2) return error.DecodeError;
                    const groups_len = readU16(ext[0..2]);
                    if (groups_len == 0 or groups_len != el - 2 or groups_len % 2 != 0) {
                        return error.DecodeError;
                    }
                },
                else => return error.DecodeError,
            }
        }

        if (!have_quic_transport_parameters) return error.MissingExtension;
        if (self.config.alpn.len > 0 and !have_alpn) return error.NoApplicationProtocol;

        self.negotiated_alpn_len = selected_alpn_len;
        if (selected_alpn_len > 0) {
            @memcpy(self.negotiated_alpn[0..selected_alpn_len], selected_alpn[0..selected_alpn_len]);
        }
        self.peer_tp_len = parsed_peer_tp_len;
        self.peer_tp_available = true;
        @memcpy(self.peer_tp[0..parsed_peer_tp_len], parsed_peer_tp[0..parsed_peer_tp_len]);
        self.server_accepted_early_data = accepted_early_data;
        self.server_encrypted_extensions_processed = true;
        self.transcript.update(msg);
        // A server may authenticate a resumed connection with a client
        // certificate too. Wait for the next handshake message and accept
        // either CertificateRequest/Certificate or Finished for an ordinary
        // PSK-only resumption.
        self.state = .client_wait_certificate_or_request;
        return ._continue;
    }

    /// Parse the server Certificate message and retain its leaf certificate
    /// for CertificateVerify (RFC 8446 §4.4.2).
    fn clientProcessCertificateOrRequest(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4) return error.DecodeError;
        if (msg[0] == @backingInt(HandshakeType.certificate)) {
            // Reuse the Certificate parser without duplicating its strict
            // certificate-list and chain-validation checks.
            self.in_offset -= msg.len;
            return self.clientProcessCertificate();
        }
        if (msg[0] == @backingInt(HandshakeType.finished) and self.psk_selected) {
            self.in_offset -= msg.len;
            return self.clientProcessServerFinished();
        }
        if (msg[0] != @backingInt(HandshakeType.certificate_request)) return error.UnexpectedMessage;

        var pos: usize = 4;
        if (pos >= msg.len or msg[pos] != 0) return error.DecodeError;
        pos += 1;
        if (pos + 2 > msg.len) return error.DecodeError;
        const extensions_len = readU16(msg[pos..]);
        pos += 2;
        if (pos + extensions_len != msg.len) return error.DecodeError;
        const extensions_end = msg.len;
        var have_signature_algorithms = false;
        var selected_signature_algorithm = false;
        var have_certificate_authorities = false;
        while (pos < extensions_end) {
            if (pos + 4 > extensions_end) return error.DecodeError;
            const extension_type = readU16(msg[pos..]);
            const extension_len = readU16(msg[pos + 2 ..]);
            pos += 4;
            if (extension_len > extensions_end - pos) return error.DecodeError;
            const extension = msg[pos .. pos + extension_len];
            pos += extension_len;
            if (extension_type == @backingInt(ExtType.signature_algorithms)) {
                if (have_signature_algorithms or extension.len < 4) return error.DecodeError;
                const algorithms_len = readU16(extension[0..]);
                if (algorithms_len == 0 or algorithms_len + 2 != extension.len or algorithms_len % 2 != 0) return error.DecodeError;
                have_signature_algorithms = true;
                const client_scheme = signatureSchemeForPrivateKeyAlgorithm(self.config.client_private_key_algorithm);
                var algorithm_pos: usize = 2;
                while (algorithm_pos < extension.len) : (algorithm_pos += 2) {
                    if (readU16(extension[algorithm_pos..]) == client_scheme) selected_signature_algorithm = true;
                }
                continue;
            }
            if (extension_type != @backingInt(ExtType.certificate_authorities)) continue;
            if (have_certificate_authorities or extension.len < 2) return error.DecodeError;
            const authorities_len = readU16(extension[0..]);
            if (authorities_len + 2 != extension.len) return error.DecodeError;
            have_certificate_authorities = true;
            var authority_pos: usize = 2;
            while (authority_pos < extension.len) {
                if (extension.len - authority_pos < 2) return error.DecodeError;
                const subject_len = readU16(extension[authority_pos..]);
                authority_pos += 2;
                if (subject_len == 0 or subject_len > extension.len - authority_pos) return error.DecodeError;
                authority_pos += subject_len;
            }
        }
        if (!have_signature_algorithms or !selected_signature_algorithm) return error.UnsupportedSignatureAlgorithm;
        try validateServerCertificateChain(self.config.client_cert_chain_der, self.out_buf.len);
        try validateClientCertificatePrivateKey(self.config);

        self.client_auth_requested = true;
        self.transcript.update(msg);
        self.state = .client_wait_certificate;
        return ._continue;
    }

    fn clientProcessCertificate(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.certificate)) return error.UnexpectedMessage;

        var pos: usize = 4;
        // certificate_request_context (1-byte length + data)
        if (pos + 1 > msg.len) return error.DecodeError;
        const ctx_len = msg[pos];
        pos += 1;
        if (ctx_len != 0) return error.DecodeError;
        if (pos + ctx_len > msg.len) return error.DecodeError;
        pos += ctx_len;
        // certificate_list (3-byte length + entries)
        if (pos + 3 > msg.len) return error.DecodeError;
        const list_len = (@as(usize, msg[pos]) << 16) |
            (@as(usize, msg[pos + 1]) << 8) |
            @as(usize, msg[pos + 2]);
        pos += 3;
        const list_end = std.math.add(usize, pos, list_len) catch return error.DecodeError;
        if (list_end != msg.len) return error.DecodeError;
        const leaf_der = try nextCertificateEntry(msg, &pos, list_end);
        if (leaf_der.len > self.server_cert.len) return error.BadCertificate;

        const chain_start = pos;
        while (pos < list_end) {
            _ = try nextCertificateEntry(msg, &pos, list_end);
        }

        // CertificateVerify uses the retained leaf. Chain validation consumes
        // the remaining leaf-to-issuer entries while their message bytes live.
        if (!self.config.skip_cert_verify) {
            try self.verifyServerCertificateChainWithLeaf(leaf_der, msg, chain_start, list_end);
        }

        self.server_cert_len = leaf_der.len;
        @memcpy(self.server_cert[0..self.server_cert_len], leaf_der);
        self.transcript.update(msg);
        self.state = .client_wait_certificate_verify;
        return ._continue;
    }

    /// Verify a retained leaf certificate with no peer-supplied intermediates.
    ///
    /// This preserves the public direct-anchor check for callers that provide
    /// a leaf out of band. Handshake processing uses the complete received
    /// certificate_list through `verifyServerCertificateChainWithLeaf` instead.
    pub fn verifyServerCertificate(self: *Tls13Handshake) HandshakeError!void {
        return self.verifyServerCertificateChainWithLeaf(self.server_cert[0..self.server_cert_len], &.{}, 0, 0);
    }

    /// Verify the retained leaf, peer-supplied issuers, and configured trust
    /// bundle. Each supplied edge validates issuer name, validity, and
    /// signature; the final supplied certificate is then verified by the
    /// bundle. Without a bundle, preserve hostname-only and optional leaf-time
    /// verification for existing callers.
    fn verifyServerCertificateChainWithLeaf(
        self: *Tls13Handshake,
        leaf_der: []const u8,
        certificate_message: []const u8,
        chain_pos: usize,
        chain_end: usize,
    ) HandshakeError!void {
        if (!certificateDerEnvelopeLooksParseable(leaf_der)) return error.BadCertificate;
        const cert: Certificate = .{
            .buffer = leaf_der,
            .index = 0,
        };
        const parsed = cert.parse() catch return error.BadCertificate;

        // Hostname (SNI) check against SAN/CN (RFC 6125).
        if (self.config.server_name) |host| {
            parsed.verifyHostName(host) catch return error.BadCertificate;
        }

        if (self.config.ca_bundle) |bundle| {
            const now = self.config.now_sec orelse return error.BadCertificate;
            try requireServerAuthenticationEku(leaf_der);
            var subject = parsed;
            var pos = chain_pos;
            var intermediate_ca_count: usize = 0;
            while (pos < chain_end) {
                const issuer_der = try nextCertificateEntry(certificate_message, &pos, chain_end);
                const issuer = (Certificate{ .buffer = issuer_der, .index = 0 }).parse() catch return error.BadCertificate;
                // Trust anchors are configured out of band; RFC 5280 CA
                // constraints apply to peer-supplied intermediates only.
                if (bundle.find(issuer.subject()) == null) {
                    const path_length = try certificateAuthorityPathLength(issuer_der);
                    if (path_length) |limit| {
                        if (intermediate_ca_count > limit) return error.BadCertificate;
                    }
                    intermediate_ca_count = std.math.add(usize, intermediate_ca_count, 1) catch return error.BadCertificate;
                }
                subject.verify(issuer, now) catch return error.BadCertificate;
                subject = issuer;
            }
            bundle.verify(subject, now) catch return error.BadCertificate;
            return;
        }

        // Preserve validity-only behavior when no trust anchor is configured.
        if (self.config.now_sec) |now| {
            const not_before = @as(i64, @intCast(parsed.validity.not_before));
            const not_after = @as(i64, @intCast(parsed.validity.not_after));
            if (now < not_before or now > not_after) return error.BadCertificate;
        }
    }

    /// Read one TLS CertificateEntry and advance `pos` past its DER bytes and
    /// per-entry extensions. The caller supplies the enclosing certificate_list
    /// end so malformed lengths cannot reach the next handshake message.
    fn nextCertificateEntry(
        certificate_message: []const u8,
        pos: *usize,
        list_end: usize,
    ) HandshakeError![]const u8 {
        if (list_end > certificate_message.len or pos.* > list_end or list_end - pos.* < 3) return error.DecodeError;
        const cert_len = (@as(usize, certificate_message[pos.*]) << 16) |
            (@as(usize, certificate_message[pos.* + 1]) << 8) |
            @as(usize, certificate_message[pos.* + 2]);
        pos.* += 3;
        if (cert_len == 0 or cert_len > list_end - pos.*) return error.DecodeError;
        const cert_der = certificate_message[pos.* .. pos.* + cert_len];
        pos.* += cert_len;
        if (list_end - pos.* < 2) return error.DecodeError;
        const extensions_len = readU16(certificate_message[pos.*..]);
        pos.* += 2;
        if (extensions_len > list_end - pos.*) return error.DecodeError;
        try validateExtensionVector(certificate_message[pos.* .. pos.* + extensions_len]);
        pos.* += extensions_len;
        return cert_der;
    }

    /// Parse CertificateVerify and store the signature, then (when
    /// verification is enabled) verify it against the server certificate's
    /// public key (RFC 8446 §4.4.3).
    fn clientProcessCertificateVerify(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.certificate_verify)) return error.UnexpectedMessage;

        var pos: usize = 4;
        // signature_scheme (2 bytes)
        if (pos + 2 > msg.len) return error.DecodeError;
        const cert_verify_scheme = readU16(msg[pos..]);
        pos += 2;
        if (!certificateVerifySignatureSchemeSupported(cert_verify_scheme)) return error.UnsupportedSignatureAlgorithm;
        // signature (2-byte length + data)
        if (pos + 2 > msg.len) return error.DecodeError;
        const sig_len = readU16(msg[pos..]);
        pos += 2;
        if (pos + sig_len > msg.len) return error.DecodeError;
        if (pos + sig_len != msg.len) return error.DecodeError;
        if (sig_len == 0) return error.DecodeError;
        if (sig_len > self.cert_verify_sig.len) return error.DecodeError;
        const cert_verify_sig = msg[pos .. pos + sig_len];

        // The signature covers the transcript up to (not including) this
        // message, so snapshot before updating the transcript.
        if (!self.config.skip_cert_verify) {
            try self.verifyCertificateVerify(self.transcript.current(), cert_verify_scheme, cert_verify_sig);
        }

        self.cert_verify_scheme = cert_verify_scheme;
        self.cert_verify_sig_len = sig_len;
        @memcpy(self.cert_verify_sig[0..self.cert_verify_sig_len], cert_verify_sig);
        self.transcript.update(msg);
        self.state = .client_wait_finished;
        return ._continue;
    }

    /// Verify the stored CertificateVerify signature against the server
    /// certificate's public key, using the transcript hash up to the
    /// Certificate message (RFC 8446 §4.4.3).
    fn verifyCertificateVerify(self: *Tls13Handshake, transcript_hash: [32]u8, scheme: u16, sig: []const u8) HandshakeError!void {
        if (self.server_cert_len == 0) return error.BadCertificate;
        if (!certificateDerEnvelopeLooksParseable(self.server_cert[0..self.server_cert_len])) return error.BadCertificate;
        const cert: Certificate = .{
            .buffer = self.server_cert[0..self.server_cert_len],
            .index = 0,
        };
        const parsed = cert.parse() catch return error.BadCertificate;
        const pub_key = parsed.pubKey();
        const pub_key_algo: Certificate.AlgorithmCategory = parsed.pub_key_algo;

        // Signed content: 0x20 × 64 + context string + 0x00 + transcript hash.
        const label = "TLS 1.3, server CertificateVerify";
        var signed: [64 + label.len + 1 + 32]u8 = undefined;
        @memset(signed[0..64], 0x20);
        @memcpy(signed[64..][0..label.len], label);
        signed[64 + label.len] = 0x00;
        @memcpy(signed[64 + label.len + 1 ..][0..32], &transcript_hash);

        try verifyCertificateVerifySignature(
            pub_key,
            pub_key_algo,
            scheme,
            sig,
            &signed,
        );
    }

    fn certificateDerEnvelopeLooksParseable(cert_der: []const u8) bool {
        if (cert_der.len < 2 or cert_der[0] != 0x30) return false;
        const len0 = cert_der[1];
        if (len0 < 0x80) {
            return 2 + @as(usize, len0) == cert_der.len;
        }
        const len_octets = @as(usize, len0 & 0x7f);
        if (len_octets == 0 or len_octets > @sizeOf(usize)) return false;
        if (2 + len_octets > cert_der.len) return false;
        if (len_octets > 1 and cert_der[2] == 0) return false;

        var body_len: usize = 0;
        for (cert_der[2..][0..len_octets]) |byte| {
            body_len = std.math.mul(usize, body_len, 256) catch return false;
            body_len = std.math.add(usize, body_len, @as(usize, byte)) catch return false;
        }
        if (body_len < 128) return false;
        const header_len = std.math.add(usize, 2, len_octets) catch return false;
        const envelope_len = std.math.add(usize, header_len, body_len) catch return false;
        return envelope_len == cert_der.len;
    }

    /// Verify the server Finished message against the transcript hash and
    /// server handshake traffic secret (RFC 8446 §4.4.4).
    fn clientProcessServerFinished(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.finished)) return error.UnexpectedMessage;

        const verify_data = msg[4..];
        if (verify_data.len != 32) return error.BadFinished; // SHA-256 → 32 bytes

        // verify_data covers the transcript up to (not including) Finished.
        const expected = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.server_handshake_traffic_secret,
            self.transcript.current(),
        );
        var received: [32]u8 = undefined;
        @memcpy(&received, verify_data[0..32]);
        if (!std.crypto.timing_safe.eql([32]u8, expected, received)) return error.BadFinished;

        // Application secrets always derive from the transcript through the
        // server Finished. In mutual TLS, the subsequent client Certificate
        // and CertificateVerify authenticate the client but must not change
        // the 1-RTT traffic secret derivation point.
        self.transcript.update(msg);
        self.key_schedule.deriveAppSecrets(self.transcript.current());
        self.state = if (self.client_auth_requested) .client_send_certificate else .client_send_finished;
        return ._continue;
    }

    /// Build the client Finished message, derive application traffic
    /// secrets, and arm the pending application key installation
    /// (RFC 8446 §4.4.4 + §7.1).
    ///
    /// At this point the transcript covers every handshake message up to and
    /// including the server Finished. Both the application secrets and the
    /// client's own verify_data are derived from that same transcript hash —
    /// the client Finished covers all messages up to (not including) itself.
    fn clientSendFinished(self: *Tls13Handshake) HandshakeError!Action {
        const th = self.transcript.current();

        // Application secrets were derived when the server Finished was
        // verified. Keep the guard so this handler is also safe for the
        // normal one-way handshake state progression.
        if (!self.key_schedule.app_secret_derived) self.key_schedule.deriveAppSecrets(th);

        // Client verify_data uses the client handshake traffic secret over the
        // same transcript hash.
        const verify_data = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.client_handshake_traffic_secret,
            th,
        );

        // Finished message: type + 3-byte length + 32-byte verify_data.
        const buf = &self.out_buf;
        buf[0] = @backingInt(HandshakeType.finished);
        const msg_len: usize = 32;
        buf[1] = @intCast((msg_len >> 16) & 0xFF);
        buf[2] = @intCast((msg_len >> 8) & 0xFF);
        buf[3] = @intCast(msg_len & 0xFF);
        @memcpy(buf[4..36], &verify_data);

        // The client Finished is appended to the transcript for completeness;
        // it is the last handshake message in TLS 1.3.
        self.transcript.update(buf[0..36]);
        self.pending_install_app = true;
        self.state = .connected;

        // Sent at the Handshake level — 1-RTT application data follows once the
        // caller installs the pending application keys.
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..36],
        } };
    }

    // ─── Server-side state handlers ──────────────────────────────────

    /// Parse a ClientHello: select a key share and ALPN, capture
    /// peer QUIC transport parameters, and update the transcript
    /// (RFC 8446 §4.1.2 + RFC 9001 §8).
    fn serverProcessClientHello(self: *Tls13Handshake) HandshakeError!Action {
        if (self.config.server_name) |expected_name| {
            if (expected_name.len == 0 or expected_name.len > self.client_sni.len) return error.DecodeError;
        }
        for (self.config.alpn, 0..) |proto, index| {
            if (proto.len == 0 or proto.len > std.math.maxInt(u8)) return error.DecodeError;
            if (localAlpnProtocolSeenBefore(self.config.alpn, index, proto)) return error.DecodeError;
        }

        const ch_msg = (try self.readHandshakeMsg());
        const msg = ch_msg orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.client_hello)) return error.UnexpectedMessage;

        const body = msg[4..];
        if (body.len < 2 + 32 + 1) return error.DecodeError;
        var pos: usize = 0;
        if (readU16(body[pos..]) != legacy_version_tls_1_2) return error.UnsupportedVersion;
        pos += 2; // legacy_version
        var parsed_client_random: [32]u8 = undefined;
        @memcpy(&parsed_client_random, body[pos..][0..32]);
        pos += 32; // random
        // legacy_session_id (QUIC does not use TLS compatibility mode)
        if (pos >= body.len) return error.DecodeError;
        const sid_len = body[pos];
        pos += 1;
        if (sid_len > 32) return error.DecodeError;
        if (pos + sid_len > body.len) return error.DecodeError;
        if (sid_len > 0) {
            @memcpy(self.peer_session_id[0..sid_len], body[pos..][0..sid_len]);
            self.peer_session_id_len = sid_len;
        }
        pos += sid_len;
        // cipher_suites — accept AES-128-GCM and ChaCha20-Poly1305; select
        // based on prefer_chacha20 (fall back to the other offered suite).
        if (pos + 2 > body.len) return error.DecodeError;
        const cs_len = readU16(body[pos..]);
        pos += 2;
        if (cs_len == 0 or cs_len % 2 != 0) return error.DecodeError;
        if (pos + cs_len > body.len) return error.DecodeError;
        var offered_chacha = false;
        var offered_aes = false;
        {
            var cs_pos: usize = 0;
            while (cs_pos + 2 <= cs_len) : (cs_pos += 2) {
                const cs = readU16(body[pos + cs_pos ..]);
                if (cs == cipher_chacha20_poly1305_sha256) offered_chacha = true;
                if (cs == cipher_aes_128_gcm_sha256) offered_aes = true;
            }
        }
        if (self.config.prefer_chacha20) {
            if (offered_chacha) {
                self.negotiated_cipher_suite = cipher_chacha20_poly1305_sha256;
            } else if (offered_aes) {
                self.negotiated_cipher_suite = cipher_aes_128_gcm_sha256;
            } else {
                return error.UnsupportedVersion;
            }
        } else {
            if (offered_aes) {
                self.negotiated_cipher_suite = cipher_aes_128_gcm_sha256;
            } else if (offered_chacha) {
                self.negotiated_cipher_suite = cipher_chacha20_poly1305_sha256;
            } else {
                return error.UnsupportedVersion;
            }
        }
        pos += cs_len;
        // compression_methods (skip; TLS 1.3 requires null but be lenient)
        if (pos >= body.len) return error.DecodeError;
        const cm_len = body[pos];
        pos += 1;
        if (pos + cm_len > body.len) return error.DecodeError;
        pos += cm_len;
        // extensions
        if (pos + 2 > body.len) return error.DecodeError;
        const ext_total = readU16(body[pos..]);
        pos += 2;
        const ext_start = pos;
        const ext_end = @min(pos + ext_total, body.len);

        var have_version = false;
        var have_server_name = false;
        var have_supported_groups = false;
        var have_signature_algorithms = false;
        var have_psk_key_exchange_modes = false;
        var have_quic_transport_parameters = false;
        var offered_early_data = false;
        var offered_psk = false;
        var client_supports_server_sig = false;
        var client_supports_psk_dhe_ke = false;
        var parsed_peer_x25519_public: ?[32]u8 = null;
        var parsed_peer_p384_public: ?P384 = null;
        var selected_alpn: [256]u8 = undefined;
        var selected_alpn_len: usize = 0;
        var offered_sni: [256]u8 = undefined;
        var offered_sni_len: usize = 0;
        var parsed_peer_tp: [1024]u8 = undefined;
        var parsed_peer_tp_len: usize = 0;
        var parsed_peer_psk_identity: [4096]u8 = undefined;
        var parsed_peer_psk_identity_len: usize = 0;
        var parsed_peer_psk_obfuscated_ticket_age: u32 = 0;
        var parsed_peer_psk_binder: [32]u8 = undefined;
        var parsed_peer_psk_binder_msg_offset: usize = 0;
        var parsed_peer_psk_identity_index: ?usize = null;
        var previous_key_share_supported_group_index: ?usize = null;
        var seen_known_extensions: u16 = 0;
        const server_sig_scheme = signatureSchemeForPrivateKeyAlgorithm(self.config.private_key_algorithm);
        while (pos < ext_end) {
            if (pos + 4 > ext_end) return error.DecodeError;
            const header_offset = pos;
            const et = readU16(body[pos..]);
            const el = readU16(body[pos + 2 ..]);
            pos += 4;
            if (pos + el > ext_end) return error.DecodeError;
            const ext = body[pos .. pos + el];
            pos += el;
            if (extensionTypeSeenBefore(body[ext_start..ext_end], header_offset - ext_start, et)) {
                return error.DecodeError;
            }
            if (clientHelloKnownExtensionBit(et)) |bit| {
                const mask = @as(u16, 1) << bit;
                if (seen_known_extensions & mask != 0) return error.DecodeError;
                seen_known_extensions |= mask;
            }
            switch (et) {
                @backingInt(ExtType.supported_versions) => {
                    // ClientHello: 1-byte list length + 2-byte versions.
                    if (el < 3) return error.DecodeError;
                    const versions_len = ext[0];
                    if (versions_len == 0 or 1 + versions_len != el or versions_len % 2 != 0) {
                        return error.DecodeError;
                    }
                    var vp: usize = 1;
                    while (vp + 2 <= el) : (vp += 2) {
                        const version = readU16(ext[vp..]);
                        if (tlsVersionSeenBefore(ext[1..el], vp - 1, version)) {
                            return error.DecodeError;
                        }
                        if (version == version_tls_1_3) {
                            have_version = true;
                        }
                    }
                },
                @backingInt(ExtType.key_share) => {
                    // client_shares_len(2) + [group(2) + key_len(2) + key]
                    if (el < 2) return error.DecodeError;
                    const shares_len = readU16(ext[0..2]);
                    if (shares_len == 0) return error.NoKeyShare;
                    if (shares_len != el - 2) return error.DecodeError;
                    var sp: usize = 2; // skip client_shares_len
                    while (sp + 4 <= el) {
                        const entry_offset = sp - 2;
                        const group = readU16(ext[sp..]);
                        const klen = readU16(ext[sp + 2 ..]);
                        sp += 4;
                        if (klen == 0) return error.DecodeError;
                        if (sp + klen > el) return error.DecodeError;
                        if (keyShareGroupSeenBefore(ext[2..el], entry_offset, group)) return error.DecodeError;
                        if (clientHelloSupportedGroupsContains(body[ext_start..ext_end], group)) |listed| {
                            if (!listed) {
                                if (group == group_x25519 or group == group_secp384r1) return error.NoKeyShare;
                                // RFC 8446 §4.2.8: ignore key shares for
                                // groups we do not support.
                                sp += klen;
                                continue;
                            }
                            const group_index = clientHelloSupportedGroupIndex(body[ext_start..ext_end], group) orelse return error.DecodeError;
                            if (previous_key_share_supported_group_index) |previous_index| {
                                if (group_index <= previous_index) return error.DecodeError;
                            }
                            previous_key_share_supported_group_index = group_index;
                        }
                        if (group == group_x25519) {
                            if (klen != 32) return error.DecodeError;
                            parsed_peer_x25519_public = ext[sp..][0..32].*;
                        } else if (group == group_secp384r1) {
                            // RFC 8446 §4.2.8.2 requires an uncompressed SEC1 point.
                            if (klen != 97) return error.DecodeError;
                            parsed_peer_p384_public = P384.fromSec1(ext[sp..][0..97]) catch return error.DecodeError;
                        } else if (group == group_secp256r1) {
                            if (klen != 65) return error.DecodeError;
                        }
                        sp += klen;
                    }
                    if (sp != el) return error.DecodeError;
                },
                @backingInt(ExtType.alpn) => {
                    if (el < 2) return error.DecodeError;
                    const list_len = readU16(ext[0..2]);
                    if (list_len == 0 or 2 + list_len != el) return error.DecodeError;
                    var ap: usize = 2;
                    while (ap < el) {
                        if (ap + 1 > el) return error.DecodeError;
                        const entry_offset = ap - 2;
                        const plen = ext[ap];
                        ap += 1;
                        if (plen == 0 or ap + plen > el) return error.DecodeError;
                        const proto = ext[ap .. ap + plen];
                        if (alpnProtocolSeenBefore(ext[2..el], entry_offset, proto)) {
                            return error.DecodeError;
                        }
                        for (self.config.alpn) |our| {
                            if (std.mem.eql(u8, proto, our)) {
                                selected_alpn_len = @min(plen, selected_alpn.len);
                                @memcpy(
                                    selected_alpn[0..selected_alpn_len],
                                    proto[0..selected_alpn_len],
                                );
                                break;
                            }
                        }
                        ap += plen;
                    }
                },
                @backingInt(ExtType.supported_groups) => {
                    if (el < 2) return error.DecodeError;
                    const groups_len = readU16(ext[0..2]);
                    if (groups_len == 0 or groups_len != el - 2 or groups_len % 2 != 0) {
                        return error.DecodeError;
                    }
                    have_supported_groups = true;
                    var gp: usize = 2;
                    while (gp + 2 <= el) : (gp += 2) {
                        const group = readU16(ext[gp..]);
                        if (namedGroupSeenBefore(ext[2..el], gp - 2, group)) {
                            return error.DecodeError;
                        }
                    }
                },
                @backingInt(ExtType.signature_algorithms) => {
                    if (el < 2) return error.DecodeError;
                    const schemes_len = readU16(ext[0..2]);
                    if (schemes_len == 0 or 2 + schemes_len != el or schemes_len % 2 != 0) {
                        return error.DecodeError;
                    }
                    have_signature_algorithms = true;
                    var sp: usize = 2;
                    while (sp + 2 <= el) : (sp += 2) {
                        const scheme = readU16(ext[sp..]);
                        if (signatureSchemeSeenBefore(ext[2..el], sp - 2, scheme)) {
                            return error.DecodeError;
                        }
                        if (scheme == server_sig_scheme) {
                            client_supports_server_sig = true;
                        }
                    }
                },
                @backingInt(ExtType.server_name) => {
                    if (el < 2) return error.DecodeError;
                    const list_len = readU16(ext[0..2]);
                    if (list_len == 0 or 2 + list_len != el) return error.DecodeError;
                    var sp: usize = 2;
                    var seen_name_types = @as([256]bool, @splat(false));
                    var saw_host_name = false;
                    while (sp < el) {
                        if (sp + 3 > el) return error.DecodeError;
                        const name_type = ext[sp];
                        const name_len = readU16(ext[sp + 1 ..]);
                        sp += 3;
                        if (name_len == 0 or sp + name_len > el) return error.DecodeError;
                        const offered_name = ext[sp .. sp + name_len];
                        sp += name_len;
                        if (seen_name_types[name_type]) return error.DecodeError;
                        seen_name_types[name_type] = true;
                        if (name_type == 0) {
                            if (saw_host_name) return error.DecodeError;
                            saw_host_name = true;
                            have_server_name = true;
                            if (offered_name.len > offered_sni.len) return error.DecodeError;
                            @memcpy(offered_sni[0..offered_name.len], offered_name);
                            offered_sni_len = offered_name.len;
                            if (self.config.server_name) |expected_name| {
                                if (!std.ascii.eqlIgnoreCase(offered_name, expected_name)) {
                                    return error.UnrecognizedName;
                                }
                            }
                        }
                    }
                },
                @backingInt(ExtType.quic_transport_parameters) => {
                    if (el > parsed_peer_tp.len) return error.DecodeError;
                    parsed_peer_tp_len = el;
                    @memcpy(parsed_peer_tp[0..parsed_peer_tp_len], ext);
                    have_quic_transport_parameters = true;
                },
                @backingInt(ExtType.psk_key_exchange_modes) => {
                    if (el < 2) return error.DecodeError;
                    const modes_len = ext[0];
                    if (modes_len == 0 or 1 + modes_len != el) return error.DecodeError;
                    have_psk_key_exchange_modes = true;
                    var mp: usize = 1;
                    while (mp < el) : (mp += 1) {
                        if (pskKeyExchangeModeSeenBefore(ext[1..el], mp - 1, ext[mp])) {
                            return error.DecodeError;
                        }
                        if (ext[mp] == 0x01) {
                            client_supports_psk_dhe_ke = true;
                        }
                    }
                },
                @backingInt(ExtType.early_data) => {
                    // Empty extension (RFC 8446 §4.2.10): the client signals
                    // 0-RTT intent. The server only records the offer here;
                    // acceptance is gated on a matching PSK and policy.
                    if (el != 0) return error.DecodeError;
                    offered_early_data = true;
                },
                @backingInt(ExtType.pre_shared_key) => {
                    // RFC 8446 §4.2.11. Must be the last extension; parse the
                    // first offered identity + binder. identities<7..2^16-1>
                    // then binders<33..2^16-1>.
                    if (pos != ext_end) return error.DecodeError;
                    offered_psk = true;
                    var pp: usize = 0;
                    if (pp + 2 > el) return error.DecodeError;
                    const identities_len = readU16(ext[pp..]);
                    pp += 2;
                    if (pp + identities_len > el) return error.DecodeError;
                    if (identities_len < 7) return error.DecodeError;
                    const identities_end = pp + identities_len;
                    var identity_count: usize = 0;
                    while (pp < identities_end) {
                        if (pp + 2 > identities_end) return error.DecodeError;
                        const identity_len = readU16(ext[pp..]);
                        pp += 2;
                        if (identity_len == 0) return error.DecodeError;
                        if (pp + identity_len + 4 > identities_end) return error.DecodeError;
                        const identity = ext[pp..][0..identity_len];
                        const obfuscated_ticket_age = readU32(ext[pp + identity_len ..]);
                        const identity_matches_config = self.server_psk_identity_len == 0 or
                            (identity_len == self.server_psk_identity_len and
                                std.mem.eql(
                                    u8,
                                    identity,
                                    self.server_psk_identity[0..self.server_psk_identity_len],
                                ));
                        const identity_age_allowed = self.serverPskTicketAgeAllowed(obfuscated_ticket_age);
                        if (identity_count == 0 or
                            (parsed_peer_psk_identity_index == null and identity_matches_config and identity_age_allowed))
                        {
                            if (identity_len > parsed_peer_psk_identity.len) return error.DecodeError;
                            @memcpy(parsed_peer_psk_identity[0..identity_len], identity);
                            parsed_peer_psk_identity_len = identity_len;
                            parsed_peer_psk_obfuscated_ticket_age = obfuscated_ticket_age;
                            if (identity_matches_config and identity_age_allowed) {
                                parsed_peer_psk_identity_index = identity_count;
                            }
                        }
                        pp += identity_len;
                        pp += 4; // obfuscated_ticket_age
                        identity_count += 1;
                    }
                    if (pp != identities_end or identity_count == 0) return error.DecodeError;
                    if (pp + 2 > el) return error.DecodeError;
                    const binders_len = readU16(ext[pp..]);
                    pp += 2;
                    if (binders_len < 33) return error.DecodeError;
                    if (pp + binders_len != el) return error.DecodeError;
                    const binders_end = pp + binders_len;
                    const binder_capture_index = parsed_peer_psk_identity_index orelse 0;
                    var binder_count: usize = 0;
                    while (pp < binders_end) {
                        if (pp + 1 > binders_end) return error.DecodeError;
                        const binder_len = ext[pp];
                        pp += 1;
                        if (binder_len != self.peer_psk_binder.len or pp + binder_len > binders_end) {
                            return error.DecodeError;
                        }
                        if (binder_count == binder_capture_index) {
                            @memcpy(&parsed_peer_psk_binder, ext[pp..][0..binder_len]);
                            // Record the binder's offset within the ClientHello
                            // message so the truncated transcript hash can be
                            // recomputed for verification. `ext` starts at body
                            // offset (pos - el); binder starts at ext offset pp.
                            parsed_peer_psk_binder_msg_offset = 4 + (pos - el) + pp;
                        }
                        pp += binder_len;
                        binder_count += 1;
                    }
                    if (pp != binders_end or binder_count != identity_count) return error.DecodeError;
                },
                else => {}, // ignore unrecognized extensions
            }
        }

        if (!have_version) return error.UnsupportedVersion;
        if (parsed_peer_x25519_public == null and parsed_peer_p384_public == null) return error.NoKeyShare;
        if (!have_supported_groups) return error.MissingExtension;
        if (!have_quic_transport_parameters) return error.MissingExtension;
        if (self.config.alpn.len > 0 and selected_alpn_len == 0) return error.NoApplicationProtocol;
        if (self.config.server_name != null and !have_server_name) return error.UnrecognizedName;
        // RFC 9001 §4.5: a client sending early_data without a pre_shared_key
        // (e.g. probing 0-RTT support) is tolerated — ignore the 0-RTT offer
        // rather than rejecting the handshake.
        if (offered_early_data and !offered_psk) offered_early_data = false;
        if (offered_psk and !have_psk_key_exchange_modes) return error.MissingExtension;
        if (offered_psk and !client_supports_psk_dhe_ke) return error.UnsupportedPskKeyExchangeMode;

        // Update the transcript. When the client offered a PSK, split the
        // update at the binder so the truncated transcript hash can be used
        // to verify the binder (RFC 8446 §4.2.11).
        var next_transcript = self.transcript;
        var next_key_schedule = self.key_schedule;
        var next_psk_selected = false;
        var next_psk_selected_identity: u16 = 0;
        var next_peer_psk_binder_valid = false;
        var next_server_early_traffic_secret: [secret_len]u8 = undefined;
        var next_server_early_traffic_secret_derived = false;
        if (offered_psk) {
            const binder_offset = parsed_peer_psk_binder_msg_offset;
            next_transcript.update(msg[0..binder_offset]);
            const truncated_hash = next_transcript.current();
            next_transcript.update(msg[binder_offset..]);
            const identity_matches = self.server_psk_identity_len == 0 or
                (parsed_peer_psk_identity_len == self.server_psk_identity_len and
                    std.mem.eql(
                        u8,
                        parsed_peer_psk_identity[0..parsed_peer_psk_identity_len],
                        self.server_psk_identity[0..self.server_psk_identity_len],
                    ));
            const ticket_age_allowed = self.serverPskTicketAgeAllowed(parsed_peer_psk_obfuscated_ticket_age);
            // If the server holds a PSK and the offered identity matches the
            // configured ticket identity and ticket-age policy, verify the
            // binder. A shared replay filter, when configured, consumes the
            // identity only after the binder verifies and only when the peer
            // offered early_data, so invalid binders cannot burn a ticket and
            // ordinary 1-RTT PSK resumption is not constrained by 0-RTT replay
            // policy. Derive the client early traffic secret only when the
            // peer actually offered early_data; PSK-only resumption must not
            // open a 0-RTT receive path. A non-matching, stale, or replayed
            // early-data identity leaves PSK unselected so the handshake can
            // continue on the certificate path.
            if (self.server_psk != null and identity_matches and ticket_age_allowed) {
                const binder_key = next_key_schedule.deriveBinderKey();
                const expected = KeySchedule.computeFinishedVerifyData(binder_key, truncated_hash);
                next_peer_psk_binder_valid = std.crypto.timing_safe.eql(
                    [32]u8,
                    expected,
                    parsed_peer_psk_binder,
                );
                if (!next_peer_psk_binder_valid) return error.BadFinished;
                const replay_allowed = if (offered_early_data) replay: {
                    const filter = self.config.server_psk_replay_filter orelse break :replay true;
                    break :replay filter.consume(parsed_peer_psk_identity[0..parsed_peer_psk_identity_len]);
                } else true;
                next_psk_selected = replay_allowed;
                next_psk_selected_identity = if (replay_allowed)
                    std.math.cast(u16, parsed_peer_psk_identity_index orelse 0) orelse return error.DecodeError
                else
                    0;
                if (replay_allowed and offered_early_data) {
                    next_server_early_traffic_secret = next_key_schedule.deriveEarlyTrafficSecret(next_transcript.current());
                    next_server_early_traffic_secret_derived = true;
                }
            }
        } else {
            next_transcript.update(msg);
        }
        if (!next_psk_selected and self.server_psk != null) {
            next_key_schedule = KeySchedule.init();
        }
        if (!next_psk_selected) {
            if (offered_psk and self.config.cert_chain_der.len == 0) {
                return error.BadCertificate;
            }
            if (self.config.cert_chain_der.len > 0 and !have_signature_algorithms) return error.MissingExtension;
            if (have_signature_algorithms and !client_supports_server_sig) return error.UnsupportedSignatureAlgorithm;
            if (self.config.cert_chain_der.len > 0) {
                try validateServerCertificateChain(self.config.cert_chain_der, self.out_buf.len);
                try validateServerCertificatePrivateKey(self.config);
            }
        }
        try validateRequiredClientAuth(self.config);
        self.transcript = next_transcript;
        self.key_schedule = next_key_schedule;
        self.psk_selected = next_psk_selected;
        self.psk_selected_identity = next_psk_selected_identity;
        self.client_random = parsed_client_random;
        self.client_random_available = true;
        self.negotiated_alpn_len = selected_alpn_len;
        if (selected_alpn_len > 0) {
            @memcpy(self.negotiated_alpn[0..selected_alpn_len], selected_alpn[0..selected_alpn_len]);
        }
        self.client_sni_len = offered_sni_len;
        if (offered_sni_len > 0) {
            @memcpy(self.client_sni[0..offered_sni_len], offered_sni[0..offered_sni_len]);
        }
        if (parsed_peer_x25519_public) |public| {
            self.peer_x25519_public = public;
            self.negotiated_group = group_x25519;
        } else {
            self.peer_p384_public = parsed_peer_p384_public.?;
            self.negotiated_group = group_secp384r1;
        }
        self.peer_offered_early_data = offered_early_data;
        self.peer_offered_psk = offered_psk;
        if (offered_psk) {
            self.peer_psk_identity_len = parsed_peer_psk_identity_len;
            @memcpy(self.peer_psk_identity[0..parsed_peer_psk_identity_len], parsed_peer_psk_identity[0..parsed_peer_psk_identity_len]);
            self.peer_psk_obfuscated_ticket_age = parsed_peer_psk_obfuscated_ticket_age;
            self.peer_psk_binder = parsed_peer_psk_binder;
            self.peer_psk_binder_msg_offset = parsed_peer_psk_binder_msg_offset;
        }
        self.peer_psk_binder_valid = next_peer_psk_binder_valid;
        if (next_server_early_traffic_secret_derived) {
            self.server_early_traffic_secret = next_server_early_traffic_secret;
            self.server_early_traffic_secret_derived = true;
        }
        self.peer_tp_len = parsed_peer_tp_len;
        self.peer_tp_available = true;
        if (parsed_peer_tp_len > 0) {
            @memcpy(self.peer_tp[0..parsed_peer_tp_len], parsed_peer_tp[0..parsed_peer_tp_len]);
        }
        self.state = .server_send_server_hello;
        return ._continue;
    }

    fn serverPskTicketAgeAllowed(self: *const Tls13Handshake, peer_obfuscated_ticket_age: u32) bool {
        const ticket_age_add = self.server_psk_ticket_age_add orelse return true;
        const max_age_ms = self.server_psk_max_ticket_age_ms orelse return true;
        const ticket_age_ms = peer_obfuscated_ticket_age -% ticket_age_add;
        return ticket_age_ms <= max_age_ms;
    }

    /// Build a ServerHello, complete the key exchange, and derive
    /// handshake traffic secrets (RFC 8446 §4.1.3 + §7.1).
    fn serverBuildServerHello(self: *Tls13Handshake) HandshakeError!Action {
        var shared: [48]u8 = undefined;
        defer crypto.secureZero(u8, &shared);
        var p384_public: [97]u8 = undefined;
        const public_key: []const u8, const shared_len: usize = if (self.negotiated_group == group_secp384r1) p384: {
            var seed: [EcdsaP384Sha384.KeyPair.seed_length]u8 = undefined;
            defer crypto.secureZero(u8, &seed);
            secureRandomBytes(&seed);
            var pair = EcdsaP384Sha384.KeyPair.generateDeterministic(seed) catch return error.InternalError;
            defer crypto.secureZero(u8, &pair.secret_key.bytes);
            const point = self.peer_p384_public.mul(pair.secret_key.bytes, .big) catch return error.DecodeError;
            shared = point.affineCoordinates().x.toBytes(.big);
            p384_public = pair.public_key.toUncompressedSec1();
            break :p384 .{ &p384_public, shared.len };
        } else x25519: {
            shared[0..32].* = X25519.scalarmult(self.x25519_secret, self.peer_x25519_public) catch return error.DecodeError;
            break :x25519 .{ &self.x25519_public, 32 };
        };

        var server_random: [32]u8 = undefined;
        secureRandomBytes(&server_random);

        const buf = &self.out_buf;
        var pos: usize = 4;
        // legacy_version 0x0303
        buf[pos] = 0x03;
        buf[pos + 1] = 0x03;
        pos += 2;
        // random
        @memcpy(buf[pos..][0..32], &server_random);
        pos += 32;
        // legacy_session_id echo (RFC 8446 §4.1.3: echo client's value)
        buf[pos] = self.peer_session_id_len;
        pos += 1;
        if (self.peer_session_id_len > 0) {
            @memcpy(buf[pos..][0..self.peer_session_id_len], self.peer_session_id[0..self.peer_session_id_len]);
            pos += self.peer_session_id_len;
        }
        // cipher_suite (negotiated above)
        writeU16(buf[pos..], self.negotiated_cipher_suite);
        pos += 2;
        // legacy_compression_method: null
        buf[pos] = 0;
        pos += 1;
        // extensions
        const ext_start = pos;
        pos += 2;
        // supported_versions (server picks one)
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.supported_versions), 2);
        writeU16(buf[pos..], version_tls_1_3);
        pos += 2;
        // key_share (server: selected group + 2-byte key length + key)
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.key_share), 4 + public_key.len);
        writeU16(buf[pos..], self.negotiated_group);
        pos += 2;
        writeU16(buf[pos..], @intCast(public_key.len));
        pos += 2;
        @memcpy(buf[pos..][0..public_key.len], public_key);
        pos += public_key.len;
        if (self.psk_selected) {
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.pre_shared_key), 2);
            writeU16(buf[pos..], self.psk_selected_identity);
            pos += 2;
        }
        const ext_len = pos - ext_start - 2;
        writeU16(buf[ext_start..], @intCast(ext_len));
        const msg_len = pos - 4;
        buf[0] = @backingInt(HandshakeType.server_hello);
        buf[1] = @intCast((msg_len >> 16) & 0xFF);
        buf[2] = @intCast((msg_len >> 8) & 0xFF);
        buf[3] = @intCast(msg_len & 0xFF);

        self.server_random = server_random;
        self.server_random_available = true;
        self.transcript.update(buf[0..pos]);
        self.key_schedule.deriveHandshakeSecrets(shared[0..shared_len], self.transcript.current());

        self.pending_install_handshake = true;
        self.state = .server_send_encrypted_extensions;
        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..pos],
        } };
    }

    /// Build EncryptedExtensions carrying the negotiated ALPN and the server's
    /// QUIC transport parameters (RFC 8446 §4.3.1 + RFC 9001 §8).
    fn serverBuildEncryptedExtensions(self: *Tls13Handshake) HandshakeError!Action {
        // Local transport parameters are transcript material. Reject oversized
        // bytes before writing EncryptedExtensions or advancing server state.
        if (self.local_tp_too_large) return error.DecodeError;
        const alpn = self.negotiated_alpn[0..self.negotiated_alpn_len];
        const tp = self.tp_encoded[0..self.tp_encoded_len];
        if (alpn.len > std.math.maxInt(u8)) return error.DecodeError;
        const alpn_ext_len = if (alpn.len > 0) 4 + 2 + 1 + alpn.len else 0;
        const tp_ext_len = 4 + tp.len;
        const accept_early_data = self.server_early_traffic_secret_derived and self.server_accepts_early_data;
        const early_data_ext_len: usize = if (accept_early_data) 4 else 0;
        var total_len = std.math.add(usize, 4 + 2, alpn_ext_len) catch return error.DecodeError;
        total_len = std.math.add(usize, total_len, early_data_ext_len) catch return error.DecodeError;
        total_len = std.math.add(usize, total_len, tp_ext_len) catch return error.DecodeError;
        if (total_len > self.out_buf.len) return error.DecodeError;
        const len = buildEncryptedExtensionsWithEarlyData(&self.out_buf, alpn, tp, accept_early_data);
        self.transcript.update(self.out_buf[0..len]);
        self.state = if (self.config.require_client_auth) .server_send_certificate_request else if (self.psk_selected) .server_send_finished else .server_send_certificate;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..len],
        } };
    }

    /// Build the Certificate message from the configured leaf-first chain
    /// (RFC 8446 §4.4.2).
    fn serverBuildCertificateRequest(self: *Tls13Handshake) HandshakeError!Action {
        try validateRequiredClientAuth(self.config);
        const buf = &self.out_buf;
        // Empty request context, a mandatory signature_algorithms extension,
        // and optional CA-subject selection hints matching rustls's default
        // WebPkiClientVerifier behavior.
        var client_ca_subjects_len: usize = 2;
        for (self.config.client_ca_subjects) |subject| {
            if (subject.len == 0 or subject.len > std.math.maxInt(u16)) return error.BadCertificate;
            client_ca_subjects_len = std.math.add(usize, client_ca_subjects_len, 2 + subject.len) catch return error.BadCertificate;
            if (client_ca_subjects_len > std.math.maxInt(u16)) return error.BadCertificate;
        }
        const ca_extension_len: usize = if (self.config.client_ca_subjects.len == 0) 0 else 4 + client_ca_subjects_len;
        const extensions_len: usize = 4 + 10 + ca_extension_len;
        const body_len: usize = 1 + 2 + extensions_len;
        if (4 + body_len > buf.len) return error.DecodeError;
        buf[0] = @backingInt(HandshakeType.certificate_request);
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = @intCast(body_len);
        var pos: usize = 4;
        buf[pos] = 0;
        pos += 1;
        writeU16(buf[pos..], @intCast(extensions_len));
        pos += 2;
        pos = writeExtHeader(buf, pos, @backingInt(ExtType.signature_algorithms), 10);
        writeU16(buf[pos..], 8);
        pos += 2;
        writeU16(buf[pos..], sig_ecdsa_secp256r1_sha256);
        pos += 2;
        writeU16(buf[pos..], sig_ecdsa_secp384r1_sha384);
        pos += 2;
        writeU16(buf[pos..], sig_ed25519);
        pos += 2;
        writeU16(buf[pos..], sig_rsa_pss_rsae_sha256);
        pos += 2;
        if (self.config.client_ca_subjects.len > 0) {
            pos = writeExtHeader(buf, pos, @backingInt(ExtType.certificate_authorities), client_ca_subjects_len);
            writeU16(buf[pos..], @intCast(client_ca_subjects_len - 2));
            pos += 2;
            for (self.config.client_ca_subjects) |subject| {
                writeU16(buf[pos..], @intCast(subject.len));
                pos += 2;
                @memcpy(buf[pos..][0..subject.len], subject);
                pos += subject.len;
            }
        }
        self.transcript.update(buf[0..pos]);
        self.state = .server_send_certificate;
        return .{ .send_data = .{ .level = .handshake, .data = buf[0..pos] } };
    }

    fn clientBuildCertificate(self: *Tls13Handshake) HandshakeError!Action {
        try validateServerCertificateChain(self.config.client_cert_chain_der, self.out_buf.len);
        try validateClientCertificatePrivateKey(self.config);
        const len = buildCertificateChain(&self.out_buf, self.config.client_cert_chain_der) orelse return error.BadCertificate;
        self.transcript.update(self.out_buf[0..len]);
        self.state = .client_send_certificate_verify;
        return .{ .send_data = .{ .level = .handshake, .data = self.out_buf[0..len] } };
    }

    fn serverBuildCertificate(self: *Tls13Handshake) HandshakeError!Action {
        try validateServerCertificateChain(self.config.cert_chain_der, self.out_buf.len);
        const len = buildCertificateChain(&self.out_buf, self.config.cert_chain_der) orelse return error.BadCertificate;
        self.transcript.update(self.out_buf[0..len]);
        self.state = .server_send_certificate_verify;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..len],
        } };
    }

    /// Build CertificateVerify, signing the transcript hash up to the
    /// Certificate with the configured private key (RFC 8446 §4.4.3).
    fn serverBuildCertificateVerify(self: *Tls13Handshake) HandshakeError!Action {
        try validateServerCertificatePrivateKey(self.config);
        const private_key = self.config.private_key_bytes.?;
        const th = self.transcript.current();

        // Signed content: 0x20 × 64 + context string + 0x00 + transcript hash.
        const label = "TLS 1.3, server CertificateVerify";
        var sign_content: [64 + label.len + 1 + 32]u8 = undefined;
        @memset(sign_content[0..64], 0x20);
        @memcpy(sign_content[64..][0..label.len], label);
        sign_content[64 + label.len] = 0x00;
        @memcpy(sign_content[64 + label.len + 1 ..][0..32], &th);

        var sig_storage: [512]u8 = undefined;
        var sig_len: usize = 0;
        const sig_scheme: u16 = switch (self.config.private_key_algorithm) {
            .ecdsa_p256_sha256 => blk: {
                var der_buf: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
                const sk = EcdsaP256Sha256.SecretKey.fromBytes(private_key[0..32].*) catch return error.InternalError;
                const kp = EcdsaP256Sha256.KeyPair.fromSecretKey(sk) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const der = sig.toDer(&der_buf);
                sig_len = der.len;
                @memcpy(sig_storage[0..sig_len], der);
                break :blk sig_ecdsa_secp256r1_sha256;
            },
            .ecdsa_p384_sha384 => blk: {
                var der_buf: [EcdsaP384Sha384.Signature.der_encoded_length_max]u8 = undefined;
                const sk = EcdsaP384Sha384.SecretKey.fromBytes(private_key[0..48].*) catch return error.InternalError;
                const kp = EcdsaP384Sha384.KeyPair.fromSecretKey(sk) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const der = sig.toDer(&der_buf);
                sig_len = der.len;
                @memcpy(sig_storage[0..sig_len], der);
                break :blk sig_ecdsa_secp384r1_sha384;
            },
            .ed25519 => blk: {
                const kp = Ed25519.KeyPair.generateDeterministic(private_key[0..32].*) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const bytes = sig.toBytes();
                sig_len = bytes.len;
                @memcpy(sig_storage[0..sig_len], &bytes);
                break :blk sig_ed25519;
            },
            .rsa_pss_rsae_sha256 => blk: {
                const signature = try signRsaPssSha256(private_key, &sign_content, &sig_storage);
                sig_len = signature.len;
                break :blk sig_rsa_pss_rsae_sha256;
            },
        };

        const buf = &self.out_buf;
        var pos: usize = 4;
        writeU16(buf[pos..], sig_scheme);
        pos += 2;
        writeU16(buf[pos..], @intCast(sig_len));
        pos += 2;
        @memcpy(buf[pos..][0..sig_len], sig_storage[0..sig_len]);
        pos += sig_len;
        const body_len: u24 = @intCast(pos - 4);
        buf[0] = @backingInt(HandshakeType.certificate_verify);
        buf[1] = @intCast(body_len >> 16);
        buf[2] = @intCast((body_len >> 8) & 0xff);
        buf[3] = @intCast(body_len & 0xff);

        self.transcript.update(buf[0..pos]);
        self.state = .server_send_finished;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..pos],
        } };
    }

    fn clientBuildCertificateVerify(self: *Tls13Handshake) HandshakeError!Action {
        try validateClientCertificatePrivateKey(self.config);
        const private_key = self.config.client_private_key_bytes.?;
        const th = self.transcript.current();
        const label = "TLS 1.3, client CertificateVerify";
        var sign_content: [64 + label.len + 1 + 32]u8 = undefined;
        @memset(sign_content[0..64], 0x20);
        @memcpy(sign_content[64..][0..label.len], label);
        sign_content[64 + label.len] = 0;
        @memcpy(sign_content[64 + label.len + 1 ..][0..32], &th);

        var sig_storage: [512]u8 = undefined;
        var sig_len: usize = 0;
        const sig_scheme: u16 = switch (self.config.client_private_key_algorithm) {
            .ecdsa_p256_sha256 => blk: {
                var der_buf: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
                const sk = EcdsaP256Sha256.SecretKey.fromBytes(private_key[0..32].*) catch return error.InternalError;
                const kp = EcdsaP256Sha256.KeyPair.fromSecretKey(sk) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const der = sig.toDer(&der_buf);
                sig_len = der.len;
                @memcpy(sig_storage[0..sig_len], der);
                break :blk sig_ecdsa_secp256r1_sha256;
            },
            .ecdsa_p384_sha384 => blk: {
                var der_buf: [EcdsaP384Sha384.Signature.der_encoded_length_max]u8 = undefined;
                const sk = EcdsaP384Sha384.SecretKey.fromBytes(private_key[0..48].*) catch return error.InternalError;
                const kp = EcdsaP384Sha384.KeyPair.fromSecretKey(sk) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const der = sig.toDer(&der_buf);
                sig_len = der.len;
                @memcpy(sig_storage[0..sig_len], der);
                break :blk sig_ecdsa_secp384r1_sha384;
            },
            .ed25519 => blk: {
                const kp = Ed25519.KeyPair.generateDeterministic(private_key[0..32].*) catch return error.InternalError;
                const sig = kp.sign(&sign_content, null) catch return error.InternalError;
                const bytes = sig.toBytes();
                sig_len = bytes.len;
                @memcpy(sig_storage[0..sig_len], &bytes);
                break :blk sig_ed25519;
            },
            .rsa_pss_rsae_sha256 => blk: {
                const signature = try signRsaPssSha256(private_key, &sign_content, &sig_storage);
                sig_len = signature.len;
                break :blk sig_rsa_pss_rsae_sha256;
            },
        };

        const buf = &self.out_buf;
        var pos: usize = 4;
        writeU16(buf[pos..], sig_scheme);
        pos += 2;
        writeU16(buf[pos..], @intCast(sig_len));
        pos += 2;
        @memcpy(buf[pos..][0..sig_len], sig_storage[0..sig_len]);
        pos += sig_len;
        const body_len: u24 = @intCast(pos - 4);
        buf[0] = @backingInt(HandshakeType.certificate_verify);
        buf[1] = @intCast(body_len >> 16);
        buf[2] = @intCast((body_len >> 8) & 0xff);
        buf[3] = @intCast(body_len & 0xff);
        self.transcript.update(buf[0..pos]);
        self.state = .client_send_finished;
        return .{ .send_data = .{ .level = .handshake, .data = buf[0..pos] } };
    }

    /// Build the server Finished message and derive application traffic
    /// secrets (RFC 8446 §4.4.4 + §7.1).
    fn serverBuildFinished(self: *Tls13Handshake) HandshakeError!Action {
        // verify_data covers the transcript up to (not including) Finished.
        const verify_data = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.server_handshake_traffic_secret,
            self.transcript.current(),
        );
        const len = buildFinished(&self.out_buf, verify_data);
        self.transcript.update(self.out_buf[0..len]);

        // Application secrets derive from the transcript up to server Finished.
        self.key_schedule.deriveAppSecrets(self.transcript.current());
        self.pending_install_app = true;
        self.state = if (self.config.require_client_auth) .server_wait_client_certificate else .server_wait_client_finished;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..len],
        } };
    }

    fn serverProcessClientCertificate(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 8 or msg[0] != @backingInt(HandshakeType.certificate)) return error.UnexpectedMessage;
        var pos: usize = 4;
        if (msg[pos] != 0) return error.DecodeError;
        pos += 1;
        const list_len = (@as(usize, msg[pos]) << 16) |
            (@as(usize, msg[pos + 1]) << 8) |
            @as(usize, msg[pos + 2]);
        pos += 3;
        const list_end = std.math.add(usize, pos, list_len) catch return error.DecodeError;
        if (list_end != msg.len) return error.DecodeError;
        const leaf_der = try nextCertificateEntry(msg, &pos, list_end);
        if (leaf_der.len > self.client_cert.len) return error.BadCertificate;
        const chain_start = pos;
        while (pos < list_end) _ = try nextCertificateEntry(msg, &pos, list_end);
        try self.verifyClientCertificateChainWithLeaf(leaf_der, msg, chain_start, list_end);

        self.client_cert_len = leaf_der.len;
        @memcpy(self.client_cert[0..self.client_cert_len], leaf_der);
        self.transcript.update(msg);
        self.state = .server_wait_client_certificate_verify;
        return ._continue;
    }

    fn verifyClientCertificateChainWithLeaf(
        self: *Tls13Handshake,
        leaf_der: []const u8,
        certificate_message: []const u8,
        chain_pos: usize,
        chain_end: usize,
    ) HandshakeError!void {
        if (!certificateDerEnvelopeLooksParseable(leaf_der)) return error.BadCertificate;
        const bundle = self.config.client_ca_bundle orelse return error.BadCertificate;
        const now = self.config.now_sec orelse return error.BadCertificate;
        var subject = (Certificate{ .buffer = leaf_der, .index = 0 }).parse() catch return error.BadCertificate;
        try requireClientAuthenticationEku(leaf_der);
        var pos = chain_pos;
        var intermediate_ca_count: usize = 0;
        while (pos < chain_end) {
            const issuer_der = try nextCertificateEntry(certificate_message, &pos, chain_end);
            const issuer = (Certificate{ .buffer = issuer_der, .index = 0 }).parse() catch return error.BadCertificate;
            // Trust anchors are configured out of band; RFC 5280 CA
            // constraints apply to peer-supplied intermediates only.
            if (bundle.find(issuer.subject()) == null) {
                const path_length = try certificateAuthorityPathLength(issuer_der);
                if (path_length) |limit| {
                    if (intermediate_ca_count > limit) return error.BadCertificate;
                }
                intermediate_ca_count = std.math.add(usize, intermediate_ca_count, 1) catch return error.BadCertificate;
            }
            subject.verify(issuer, now) catch return error.BadCertificate;
            subject = issuer;
        }
        bundle.verify(subject, now) catch return error.BadCertificate;
    }

    fn serverProcessClientCertificateVerify(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 8 or msg[0] != @backingInt(HandshakeType.certificate_verify)) return error.UnexpectedMessage;
        const scheme = readU16(msg[4..]);
        if (!certificateVerifySignatureSchemeSupported(scheme)) return error.UnsupportedSignatureAlgorithm;
        const sig_len = readU16(msg[6..]);
        if (sig_len == 0 or 8 + sig_len != msg.len) return error.DecodeError;
        try self.verifyClientCertificateVerify(self.transcript.current(), scheme, msg[8..]);
        self.transcript.update(msg);
        self.state = .server_wait_client_finished;
        return ._continue;
    }

    fn verifyClientCertificateVerify(self: *Tls13Handshake, transcript_hash: [32]u8, scheme: u16, sig: []const u8) HandshakeError!void {
        if (self.client_cert_len == 0 or !certificateDerEnvelopeLooksParseable(self.client_cert[0..self.client_cert_len])) return error.BadCertificate;
        const parsed = (Certificate{ .buffer = self.client_cert[0..self.client_cert_len], .index = 0 }).parse() catch return error.BadCertificate;
        const label = "TLS 1.3, client CertificateVerify";
        var signed: [64 + label.len + 1 + 32]u8 = undefined;
        @memset(signed[0..64], 0x20);
        @memcpy(signed[64..][0..label.len], label);
        signed[64 + label.len] = 0;
        @memcpy(signed[64 + label.len + 1 ..][0..32], &transcript_hash);
        try verifyCertificateVerifySignature(parsed.pubKey(), parsed.pub_key_algo, scheme, sig, &signed);
    }

    /// Verify the client Finished message against the transcript hash and
    /// client handshake traffic secret (RFC 8446 §4.4.4).
    fn serverProcessClientFinished(self: *Tls13Handshake) HandshakeError!Action {
        const msg = (try self.readHandshakeMsg()) orelse return .wait_for_data;
        if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.finished)) return error.UnexpectedMessage;

        const verify_data = msg[4..];
        if (verify_data.len != 32) return error.BadFinished; // SHA-256 → 32 bytes

        // client Finished covers the transcript up to (not including) itself,
        // i.e. through the server Finished.
        const expected = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.client_handshake_traffic_secret,
            self.transcript.current(),
        );
        var received: [32]u8 = undefined;
        @memcpy(&received, verify_data[0..32]);
        if (!std.crypto.timing_safe.eql([32]u8, expected, received)) return error.BadFinished;

        self.transcript.update(msg);
        self.state = .connected;
        return ._continue;
    }

    /// Build a post-handshake NewSessionTicket (RFC 8446 §4.6.1) so the
    /// client can derive a resumption PSK and reuse it for 0-RTT in a future
    /// connection. The ticket is an opaque blob here (a real implementation
    /// encrypts the resumption master secret or derived PSK into it); the
    /// client only stores it as the psk_identity for the next ClientHello.
    /// The PSK itself is derived by both ends from
    /// resumption_master_secret + ticket_nonce, so the server need not ship
    /// the secret in the clear.
    pub fn serverBuildNewSessionTicket(self: *Tls13Handshake) HandshakeError!Action {
        if (!self.is_server) return error.UnexpectedMessage;
        if (self.state != .connected) return error.UnexpectedMessage;
        if (!self.key_schedule.app_secret_derived) return error.UnexpectedMessage;
        if (self.nst_sent) return error.UnexpectedMessage;
        const rms = self.key_schedule.deriveResumptionMasterSecret(self.transcript.current());

        // 16-byte ticket nonce; the PSK derived from it is available to the
        // server (e.g. for a ticket store) via derivePskFromTicket.
        var nonce: [16]u8 = undefined;
        secureRandomBytes(&nonce);
        _ = KeySchedule.derivePskFromTicket(rms, &nonce);
        var ticket_age_add: u32 = 0;
        while (ticket_age_add == 0) {
            var ticket_age_add_bytes: [4]u8 = undefined;
            secureRandomBytes(&ticket_age_add_bytes);
            ticket_age_add = readU32(&ticket_age_add_bytes);
        }

        const buf = &self.out_buf;
        var pos: usize = 4; // reserve type + 3-byte length
        // ticket_lifetime = 3600 (1 hour)
        writeU32(buf[pos..], 3600);
        pos += 4;
        // ticket_age_add masks the client's future ticket age.
        writeU32(buf[pos..], ticket_age_add);
        pos += 4;
        // ticket_nonce<0..255>
        buf[pos] = @intCast(nonce.len);
        pos += 1;
        @memcpy(buf[pos..][0..nonce.len], &nonce);
        pos += nonce.len;
        // ticket<1..2^16-1>: carry the nonce as the opaque identity.
        writeU16(buf[pos..], @intCast(nonce.len));
        pos += 2;
        @memcpy(buf[pos..][0..nonce.len], &nonce);
        pos += nonce.len;
        // extensions<0..2^16-2>: QUIC permits 0-RTT with the 0xffffffff
        // early_data sentinel (RFC 9001 §4.6.1).
        writeU16(buf[pos..], 8);
        pos += 2;
        writeU16(buf[pos..], @backingInt(ExtType.early_data));
        pos += 2;
        writeU16(buf[pos..], 4);
        pos += 2;
        writeU32(buf[pos..], 0xffffffff);
        pos += 4;

        const msg_len = pos - 4;
        buf[0] = @backingInt(HandshakeType.new_session_ticket);
        buf[1] = @intCast((msg_len >> 16) & 0xFF);
        buf[2] = @intCast((msg_len >> 8) & 0xFF);
        buf[3] = @intCast(msg_len & 0xFF);

        self.out_len = pos;
        self.nst_sent = true;
        return Action{ .send_data = .{
            .level = .application,
            .data = self.out_buf[0..self.out_len],
        } };
    }
};

// ─── Tests for ClientHello ───────────────────────────────────────────

test "Tls13Handshake client builds ClientHello with ALPN and key_share" {
    const alpn = [_][]const u8{"hq-interop"};
    const tp = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &tp);

    const action = try hs.step();
    try std.testing.expect(action == .send_data);
    const data = action.send_data.data;
    try std.testing.expect(data.len > 100);
    try std.testing.expectEqual(@as(u8, 1), data[0]); // ClientHello type

    // Verify it contains ALPN extension (0x0010)
    var found_alpn = false;
    var i: usize = 0;
    while (i + 4 < data.len) : (i += 1) {
        if (data[i] == 0x00 and data[i + 1] == 0x10) {
            found_alpn = true;
            break;
        }
    }
    try std.testing.expect(found_alpn);

    // Verify it contains SNI extension (0x0000) with "example.com"
    var found_sni = false;
    i = 0;
    while (i + 4 < data.len) : (i += 1) {
        if (data[i] == 0x00 and data[i + 1] == 0x00 and i > 40) {
            found_sni = true;
            break;
        }
    }
    try std.testing.expect(found_sni);

    // Next step should wait for data (ServerHello)
    const next = try hs.step();
    try std.testing.expect(next == .wait_for_data);
}

test "Tls13Handshake client step rejects overflowed handshake input" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    var oversized: [16385]u8 = undefined;
    @memset(&oversized, 0);

    hs.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects oversized TLS handshake message length" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    var oversized: [16384]u8 = undefined;
    fillOversizedHandshakeMessage(&oversized, .server_hello);

    hs.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client builds ClientHello with transport parameters" {
    const tp = [_]u8{ 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA };
    var hs = Tls13Handshake.initClient(.{}, &tp);

    const action = try hs.step();
    const data = action.send_data.data;

    // Verify it contains quic_transport_parameters extension (0x0039)
    var found_tp = false;
    var i: usize = 0;
    while (i + 4 < data.len) : (i += 1) {
        if (data[i] == 0x00 and data[i + 1] == 0x39) {
            found_tp = true;
            break;
        }
    }
    try std.testing.expect(found_tp);
}

test "Tls13Handshake client builds ClientHello with empty transport parameters extension" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const transport_parameters = try clientHelloExtension(hello, @backingInt(ExtType.quic_transport_parameters));

    try std.testing.expectEqual(@as(usize, 0), transport_parameters.body_len);
}

test "Tls13Handshake client rejects empty local SNI" {
    var hs = Tls13Handshake.initClient(.{
        .server_name = "",
    }, &[_]u8{});

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects oversized local SNI" {
    var long_name: [16384]u8 = undefined;
    @memset(&long_name, 'a');
    var hs = Tls13Handshake.initClient(.{
        .server_name = &long_name,
    }, &[_]u8{});

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects oversized local ALPN protocol name" {
    const long_proto = &@as([256]u8, @splat('a'));
    const alpn = [_][]const u8{long_proto};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
    }, &[_]u8{});

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects empty local ALPN protocol name" {
    const alpn = [_][]const u8{""};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
    }, &[_]u8{});

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects duplicate local ALPN protocol names" {
    const alpn = [_][]const u8{ "hq-interop", "hq-interop" };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
    }, &[_]u8{});

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects local ALPN error without committing client random" {
    const alpn = [_][]const u8{ "hq-interop", "hq-interop" };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
    }, &[_]u8{});
    const old_client_random = @as([32]u8, @splat(0x42));
    hs.client_random = old_client_random;
    const old_transcript = hs.transcript.current();

    try std.testing.expectError(error.DecodeError, hs.step());
    const new_transcript = hs.transcript.current();
    try std.testing.expectEqualSlices(u8, &old_client_random, &hs.client_random);
    try std.testing.expect(!hs.client_random_available);
    try std.testing.expectEqualSlices(u8, &old_transcript, &new_transcript);
    try std.testing.expectEqual(@as(usize, 0), hs.out_len);
    try std.testing.expectEqual(HandshakeState.client_start, hs.state);
}

test "Tls13Handshake client rejects oversized local transport parameters" {
    var tp: [1025]u8 = undefined;
    @memset(&tp, 0xaa);
    var hs = Tls13Handshake.initClient(.{}, &tp);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake isComplete is false before handshake" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    try std.testing.expect(!hs.isComplete());
    _ = try hs.step();
    try std.testing.expect(!hs.isComplete());
}

// ─── Tests for ServerHello processing ────────────────────────────────

/// Build a minimal ServerHello into `buf`. `cipher`, `include_version`, and
/// `include_key_share` let failure-injection tests omit or corrupt fields.
/// Returns the total number of bytes written.
pub fn buildServerHello(
    buf: []u8,
    server_public: [32]u8,
    cipher: u16,
    include_version: bool,
    include_key_share: bool,
) usize {
    var p: usize = 0;
    buf[p] = @backingInt(HandshakeType.server_hello);
    p += 1;
    p += 3; // length placeholder
    // legacy_version 0x0303
    buf[p] = 0x03;
    buf[p + 1] = 0x03;
    p += 2;
    // random (fixed value for deterministic tests)
    @memset(buf[p..][0..32], 0xAA);
    p += 32;
    // legacy_session_id_echo: empty
    buf[p] = 0;
    p += 1;
    // cipher_suite
    writeU16(buf[p..], cipher);
    p += 2;
    // legacy_compression_method: null
    buf[p] = 0;
    p += 1;
    // extensions
    const ext_start = p;
    p += 2;
    if (include_version) {
        p = writeExtHeader(buf, p, @backingInt(ExtType.supported_versions), 2);
        writeU16(buf[p..], version_tls_1_3);
        p += 2;
    }
    if (include_key_share) {
        p = writeExtHeader(buf, p, @backingInt(ExtType.key_share), 2 + 2 + 32);
        writeU16(buf[p..], group_x25519);
        p += 2;
        writeU16(buf[p..], 32);
        p += 2;
        @memcpy(buf[p..][0..32], &server_public);
        p += 32;
    }
    const ext_len = p - ext_start - 2;
    writeU16(buf[ext_start..], @intCast(ext_len));
    const msg_len = p - 4;
    buf[1] = @intCast((msg_len >> 16) & 0xFF);
    buf[2] = @intCast((msg_len >> 8) & 0xFF);
    buf[3] = @intCast(msg_len & 0xFF);
    return p;
}

fn buildServerHelloWithPskBeforeKeyShare(buf: []u8, server_public: [32]u8) usize {
    var p: usize = 0;
    buf[p] = @backingInt(HandshakeType.server_hello);
    p += 1;
    p += 3; // length placeholder
    buf[p] = 0x03;
    buf[p + 1] = 0x03;
    p += 2;
    @memset(buf[p..][0..32], 0xAA);
    p += 32;
    buf[p] = 0;
    p += 1;
    writeU16(buf[p..], cipher_aes_128_gcm_sha256);
    p += 2;
    buf[p] = 0;
    p += 1;

    const ext_start = p;
    p += 2;
    p = writeExtHeader(buf, p, @backingInt(ExtType.supported_versions), 2);
    writeU16(buf[p..], version_tls_1_3);
    p += 2;
    p = writeExtHeader(buf, p, @backingInt(ExtType.pre_shared_key), 2);
    writeU16(buf[p..], 0);
    p += 2;
    p = writeExtHeader(buf, p, @backingInt(ExtType.key_share), 2 + 2 + 32);
    writeU16(buf[p..], group_x25519);
    p += 2;
    writeU16(buf[p..], 32);
    p += 2;
    @memcpy(buf[p..][0..32], &server_public);
    p += 32;

    const ext_len = p - ext_start - 2;
    writeU16(buf[ext_start..], @intCast(ext_len));
    const msg_len = p - 4;
    buf[1] = @intCast((msg_len >> 16) & 0xFF);
    buf[2] = @intCast((msg_len >> 8) & 0xFF);
    buf[3] = @intCast(msg_len & 0xFF);
    return p;
}

fn appendDuplicateServerHelloExtension(buf: []u8, msg_len: usize, ext_type: u16) ![]u8 {
    if (msg_len < 4 + 2 + 32 + 1 + 2 + 1 + 2) return error.TestUnexpectedResult;
    var pos: usize = 4 + 2 + 32;
    const sid_len = buf[pos];
    pos += 1;
    if (pos + sid_len + 2 + 1 + 2 > msg_len) return error.TestUnexpectedResult;
    pos += sid_len;
    pos += 2; // cipher_suite
    pos += 1; // legacy_compression_method
    const extensions_len_offset = pos;
    const extensions_len = readU16(buf[pos..]);
    pos += 2;
    if (pos + extensions_len > msg_len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;

    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = pos;
        const current_type = readU16(buf[pos..]);
        const current_len = readU16(buf[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            const duplicate_len = 4 + current_len;
            if (msg_len + duplicate_len > buf.len) return error.TestUnexpectedResult;
            std.mem.copyForwards(u8, buf[msg_len..][0..duplicate_len], buf[header_offset..][0..duplicate_len]);
            const new_body_len = msg_len - 4 + duplicate_len;
            buf[1] = @as(u8, @intCast(new_body_len >> 16));
            buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
            buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
            writeU16(
                buf[extensions_len_offset..][0..2],
                @as(u16, @intCast(extensions_len + duplicate_len)),
            );
            return buf[0 .. msg_len + duplicate_len];
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

fn appendServerHelloRawExtension(buf: []u8, msg_len: usize, ext_type: u16, payload: []const u8) ![]u8 {
    if (payload.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const extension_len = 4 + payload.len;
    if (msg_len < 4 + 2 + 32 + 1 + 2 + 1 + 2) return error.TestUnexpectedResult;
    if (msg_len + extension_len > buf.len) return error.TestUnexpectedResult;
    var pos: usize = 4 + 2 + 32;
    const sid_len = buf[pos];
    pos += 1;
    if (pos + sid_len + 2 + 1 + 2 > msg_len) return error.TestUnexpectedResult;
    pos += sid_len;
    pos += 2; // cipher_suite
    pos += 1; // legacy_compression_method
    const extensions_len_offset = pos;
    const extensions_len = readU16(buf[pos..]);
    pos += 2;
    if (pos + extensions_len != msg_len) return error.TestUnexpectedResult;

    writeU16(buf[msg_len..][0..2], ext_type);
    writeU16(buf[msg_len + 2 ..][0..2], @as(u16, @intCast(payload.len)));
    @memcpy(buf[msg_len + 4 ..][0..payload.len], payload);

    const new_body_len = msg_len - 4 + extension_len;
    buf[1] = @as(u8, @intCast(new_body_len >> 16));
    buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
    buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
    writeU16(
        buf[extensions_len_offset..][0..2],
        @as(u16, @intCast(extensions_len + extension_len)),
    );
    return buf[0 .. msg_len + extension_len];
}

const ServerHelloExtension = struct {
    header_offset: usize,
    body_offset: usize,
    body_len: usize,
};

fn serverHelloExtension(msg: []const u8, ext_type: u16) !ServerHelloExtension {
    if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.server_hello)) return error.TestUnexpectedResult;
    var pos: usize = 4;
    if (pos + 2 + 32 + 1 + 2 + 1 + 2 > msg.len) return error.TestUnexpectedResult;
    pos += 2 + 32;
    const sid_len = msg[pos];
    pos += 1;
    if (pos + sid_len + 2 + 1 + 2 > msg.len) return error.TestUnexpectedResult;
    pos += sid_len;
    pos += 2; // cipher_suite
    pos += 1; // legacy_compression_method
    const extensions_len = readU16(msg[pos..]);
    pos += 2;
    if (pos + extensions_len != msg.len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;
    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = pos;
        const current_type = readU16(msg[pos..]);
        const current_len = readU16(msg[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            return .{
                .header_offset = header_offset,
                .body_offset = pos,
                .body_len = current_len,
            };
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

fn extendServerHelloExtensionBody(buf: []u8, msg_len: usize, ext_type: u16, extra: []const u8) ![]u8 {
    if (extra.len == 0 or extra.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    if (msg_len < 4 + 2 + 32 + 1 + 2 + 1 + 2) return error.TestUnexpectedResult;
    var pos: usize = 4 + 2 + 32;
    const sid_len = buf[pos];
    pos += 1;
    if (pos + sid_len + 2 + 1 + 2 > msg_len) return error.TestUnexpectedResult;
    pos += sid_len;
    pos += 2; // cipher_suite
    pos += 1; // legacy_compression_method
    const extensions_len_offset = pos;
    const extensions_len = readU16(buf[pos..]);
    pos += 2;
    if (pos + extensions_len > msg_len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;

    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = pos;
        const current_type = readU16(buf[pos..]);
        const current_len = readU16(buf[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            if (current_len + extra.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
            if (msg_len + extra.len > buf.len) return error.TestUnexpectedResult;
            const insert_offset = pos + current_len;
            std.mem.copyBackwards(
                u8,
                buf[insert_offset + extra.len .. msg_len + extra.len],
                buf[insert_offset..msg_len],
            );
            @memcpy(buf[insert_offset..][0..extra.len], extra);
            writeU16(buf[header_offset + 2 ..][0..2], @as(u16, @intCast(current_len + extra.len)));
            const new_body_len = msg_len - 4 + extra.len;
            buf[1] = @as(u8, @intCast(new_body_len >> 16));
            buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
            buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
            writeU16(
                buf[extensions_len_offset..][0..2],
                @as(u16, @intCast(extensions_len + extra.len)),
            );
            return buf[0 .. msg_len + extra.len];
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

test "Tls13Handshake client processes ServerHello and installs handshake keys" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{ 0x01, 0x02 });

    // Produce the ClientHello first so the transcript matches.
    const ch_action = try hs.step();
    try std.testing.expect(std.meta.activeTag(ch_action) == .send_data);
    const client_hello = ch_action.send_data.data;

    // Server X25519 key pair.
    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = sh_buf[0..sh_len];

    hs.provideData(server_hello);

    // First step parses ServerHello and derives handshake secrets.
    const cont = try hs.step();
    try std.testing.expect(std.meta.activeTag(cont) == ._continue);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expectEqualSlices(u8, server_hello[6..38], &hs.server_random);

    // Next step emits the pending install_keys(handshake) action.
    const install = try hs.step();
    try std.testing.expect(std.meta.activeTag(install) == .install_keys);
    try std.testing.expectEqual(EncryptionLevel.handshake, install.install_keys.level);

    // Rebuild the keys manually from the same transcript and shared secret.
    var th = TranscriptHash.init();
    th.update(client_hello);
    th.update(server_hello);
    const shared = try X25519.scalarmult(hs.x25519_secret, server_public);
    var ks = KeySchedule.init();
    ks.deriveHandshakeSecrets(&shared, th.current());
    const expected_seal = KeySchedule.deriveQuicKeys(ks.client_handshake_traffic_secret);
    const expected_open = KeySchedule.deriveQuicKeys(ks.server_handshake_traffic_secret);

    // Client seals with the client handshake secret, opens with the server's.
    try std.testing.expectEqualSlices(u8, &expected_seal.key, &install.install_keys.seal.key);
    try std.testing.expectEqualSlices(u8, &expected_seal.iv, &install.install_keys.seal.iv);
    try std.testing.expectEqualSlices(u8, &expected_seal.hp, &install.install_keys.seal.hp);
    try std.testing.expectEqualSlices(u8, &expected_open.key, &install.install_keys.open.key);
    try std.testing.expectEqualSlices(u8, &expected_open.iv, &install.install_keys.open.iv);
    try std.testing.expectEqualSlices(u8, &expected_open.hp, &install.install_keys.open.hp);
}

test "Tls13Handshake client rejects ServerHello wrong cipher without committing parsed state" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    const old_peer_key = @as([32]u8, @splat(0x5a));
    const old_server_random = @as([32]u8, @splat(0x24));
    hs.peer_x25519_public = old_peer_key;
    hs.server_random = old_server_random;
    hs.server_random_available = true;
    hs.psk_selected = true;
    const transcript_before = hs.transcript.current();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, 0x1302, true, true);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &hs.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_server_random, &hs.server_random);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expect(hs.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expect(!hs.key_schedule.handshake_secret_derived);
    try std.testing.expect(!hs.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

test "Tls13Handshake client rejects duplicate known ServerHello extensions" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [160]u8 = undefined;
    const base_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = try appendDuplicateServerHelloExtension(
        &sh_buf,
        base_len,
        @backingInt(ExtType.supported_versions),
    );
    hs.provideData(server_hello);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects unrequested ServerHello extension" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [160]u8 = undefined;
    const base_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = try appendServerHelloRawExtension(&sh_buf, base_len, 0xaaaa, &[_]u8{});
    hs.provideData(server_hello);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects malformed ServerHello supported_versions length" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [160]u8 = undefined;
    const base_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = try extendServerHelloExtensionBody(
        &sh_buf,
        base_len,
        @backingInt(ExtType.supported_versions),
        &[_]u8{0x00},
    );
    hs.provideData(server_hello);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects unsupported HelloRetryRequest sentinel" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    @memcpy(sh_buf[4 + 2 ..][0..32], &hello_retry_request_random);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects ServerHello that repeats ClientHello random" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    try std.testing.expect(hs.client_random_available);
    const transcript_before = hs.transcript.current();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    @memcpy(sh_buf[4 + 2 ..][0..32], &hs.client_random);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
    try std.testing.expect(!hs.server_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expect(!hs.key_schedule.handshake_secret_derived);
    try std.testing.expect(!hs.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

test "Tls13Handshake client rejects trailing bytes after ServerHello extensions" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [160]u8 = undefined;
    const base_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = try appendTrailingHandshakeByte(&sh_buf, base_len, 0xaa);
    hs.provideData(server_hello);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects ServerHello invalid legacy_version" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    writeU16(sh_buf[4..][0..2], 0x0301);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.UnsupportedVersion, hs.step());
}

test "Tls13Handshake client rejects non-empty ServerHello legacy_session_id_echo" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const sid_len_offset = 4 + 2 + 32;
    const insert_offset = sid_len_offset + 1;
    std.mem.copyBackwards(u8, sh_buf[insert_offset + 1 .. sh_len + 1], sh_buf[insert_offset..sh_len]);
    sh_buf[sid_len_offset] = 1;
    sh_buf[insert_offset] = 0xaa;
    const new_body_len = sh_len + 1 - 4;
    sh_buf[1] = @intCast((new_body_len >> 16) & 0xFF);
    sh_buf[2] = @intCast((new_body_len >> 8) & 0xFF);
    sh_buf[3] = @intCast(new_body_len & 0xFF);
    hs.provideData(sh_buf[0 .. sh_len + 1]);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects non-null ServerHello compression method" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const compression_method_offset = 4 + 2 + 32 + 1 + 2;
    sh_buf[compression_method_offset] = 1;
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects ServerHello missing supported_versions without committing parsed state" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    const old_peer_key = @as([32]u8, @splat(0x6a));
    const old_server_random = @as([32]u8, @splat(0x25));
    hs.peer_x25519_public = old_peer_key;
    hs.server_random = old_server_random;
    hs.server_random_available = true;
    hs.psk_selected = true;
    const transcript_before = hs.transcript.current();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, false, true);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.MissingExtension, hs.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &hs.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_server_random, &hs.server_random);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expect(hs.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expect(!hs.key_schedule.handshake_secret_derived);
    try std.testing.expect(!hs.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

test "Tls13Handshake client rejects ServerHello missing key_share without committing parsed state" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();
    const old_peer_key = @as([32]u8, @splat(0x7a));
    const old_server_random = @as([32]u8, @splat(0x26));
    hs.peer_x25519_public = old_peer_key;
    hs.server_random = old_server_random;
    hs.server_random_available = true;
    hs.psk_selected = true;
    const transcript_before = hs.transcript.current();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, false);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.NoKeyShare, hs.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &hs.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_server_random, &hs.server_random);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expect(hs.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expect(!hs.key_schedule.handshake_secret_derived);
    try std.testing.expect(!hs.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

test "Tls13Handshake client rejects invalid ServerHello X25519 public key" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, @as([32]u8, @splat(0)), cipher_aes_128_gcm_sha256, true, true);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects invalid ServerHello X25519 public key without committing peer key" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    const ch = try hs.step();
    try std.testing.expect(std.meta.activeTag(ch) == .send_data);
    const old_peer_key = @as([32]u8, @splat(0x42));
    const old_server_random = @as([32]u8, @splat(0x24));
    hs.peer_x25519_public = old_peer_key;
    hs.server_random = old_server_random;
    hs.server_random_available = true;
    const transcript_before = hs.transcript.current();

    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, @as([32]u8, @splat(0)), cipher_aes_128_gcm_sha256, true, true);
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.DecodeError, hs.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &hs.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_server_random, &hs.server_random);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

test "Tls13Handshake client rejects unsupported ServerHello key_share group without committing peer key" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    const ch = try hs.step();
    try std.testing.expect(std.meta.activeTag(ch) == .send_data);
    const old_peer_key = @as([32]u8, @splat(0x42));
    const old_server_random = @as([32]u8, @splat(0x24));
    hs.peer_x25519_public = old_peer_key;
    hs.server_random = old_server_random;
    hs.server_random_available = true;
    const transcript_before = hs.transcript.current();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const key_share = try serverHelloExtension(sh_buf[0..sh_len], @backingInt(ExtType.key_share));
    writeU16(sh_buf[key_share.body_offset..][0..2], 0x0018); // secp384r1 (unsupported)
    hs.provideData(sh_buf[0..sh_len]);

    try std.testing.expectError(error.NoKeyShare, hs.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &hs.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_server_random, &hs.server_random);
    try std.testing.expect(hs.server_random_available);
    try std.testing.expect(!hs.key_schedule.handshake_secret_derived);
    try std.testing.expect(!hs.pending_install_handshake);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_server_hello, hs.state);
}

// ─── Tests for client handshake completion ───────────────────────────

/// Build a minimal EncryptedExtensions carrying an optional ALPN protocol
/// and a mandatory opaque QUIC transport parameters blob.
pub fn buildEncryptedExtensions(buf: []u8, alpn: []const u8, peer_tp: []const u8) usize {
    return buildEncryptedExtensionsWithEarlyData(buf, alpn, peer_tp, false);
}

fn buildEncryptedExtensionsWithEarlyData(buf: []u8, alpn: []const u8, peer_tp: []const u8, accept_early_data: bool) usize {
    var p: usize = 0;
    buf[p] = @backingInt(HandshakeType.encrypted_extensions);
    p += 1;
    p += 3; // length placeholder
    const ext_start = p;
    p += 2; // extensions length placeholder
    if (alpn.len > 0) {
        const alpn_ext_len = 2 + 1 + alpn.len;
        p = writeExtHeader(buf, p, @backingInt(ExtType.alpn), alpn_ext_len);
        writeU16(buf[p..], @intCast(1 + alpn.len));
        p += 2;
        buf[p] = @intCast(alpn.len);
        p += 1;
        @memcpy(buf[p..][0..alpn.len], alpn);
        p += alpn.len;
    }
    if (accept_early_data) {
        p = writeExtHeader(buf, p, @backingInt(ExtType.early_data), 0);
    }
    p = writeExtHeader(buf, p, @backingInt(ExtType.quic_transport_parameters), peer_tp.len);
    @memcpy(buf[p..][0..peer_tp.len], peer_tp);
    p += peer_tp.len;
    const ext_len = p - ext_start - 2;
    writeU16(buf[ext_start..], @intCast(ext_len));
    const msg_len = p - 4;
    buf[1] = @intCast((msg_len >> 16) & 0xFF);
    buf[2] = @intCast((msg_len >> 8) & 0xFF);
    buf[3] = @intCast(msg_len & 0xFF);
    return p;
}

fn appendDuplicateEncryptedExtensionsExtension(buf: []u8, msg_len: usize, ext_type: u16) ![]u8 {
    if (msg_len < 6 or buf[0] != @backingInt(HandshakeType.encrypted_extensions)) {
        return error.TestUnexpectedResult;
    }
    var pos: usize = 4;
    const extensions_len_offset = pos;
    const extensions_len = readU16(buf[pos..]);
    pos += 2;
    if (pos + extensions_len > msg_len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;

    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = pos;
        const current_type = readU16(buf[pos..]);
        const current_len = readU16(buf[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            const duplicate_len = 4 + current_len;
            if (msg_len + duplicate_len > buf.len) return error.TestUnexpectedResult;
            std.mem.copyForwards(u8, buf[msg_len..][0..duplicate_len], buf[header_offset..][0..duplicate_len]);
            const new_body_len = msg_len - 4 + duplicate_len;
            buf[1] = @as(u8, @intCast(new_body_len >> 16));
            buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
            buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
            writeU16(
                buf[extensions_len_offset..][0..2],
                @as(u16, @intCast(extensions_len + duplicate_len)),
            );
            return buf[0 .. msg_len + duplicate_len];
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

fn appendEncryptedExtensionsRawExtension(buf: []u8, msg_len: usize, ext_type: u16, payload: []const u8) ![]u8 {
    if (payload.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    if (msg_len < 6 or buf[0] != @backingInt(HandshakeType.encrypted_extensions)) {
        return error.TestUnexpectedResult;
    }
    const extension_len = 4 + payload.len;
    if (msg_len + extension_len > buf.len) return error.TestUnexpectedResult;
    const extensions_len = readU16(buf[4..]);
    if (6 + extensions_len != msg_len) return error.TestUnexpectedResult;

    writeU16(buf[msg_len..][0..2], ext_type);
    writeU16(buf[msg_len + 2 ..][0..2], @as(u16, @intCast(payload.len)));
    @memcpy(buf[msg_len + 4 ..][0..payload.len], payload);

    const new_body_len = msg_len - 4 + extension_len;
    buf[1] = @as(u8, @intCast(new_body_len >> 16));
    buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
    buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
    writeU16(buf[4..][0..2], @as(u16, @intCast(extensions_len + extension_len)));
    return buf[0 .. msg_len + extension_len];
}

const EncryptedExtensionsExtension = struct {
    header_offset: usize,
    body_offset: usize,
    body_len: usize,
};

fn encryptedExtensionsExtension(msg: []const u8, ext_type: u16) !EncryptedExtensionsExtension {
    if (msg.len < 6 or msg[0] != @backingInt(HandshakeType.encrypted_extensions)) {
        return error.TestUnexpectedResult;
    }
    var pos: usize = 4;
    const extensions_len = readU16(msg[pos..]);
    pos += 2;
    if (pos + extensions_len != msg.len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;

    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = pos;
        const current_type = readU16(msg[pos..]);
        const current_len = readU16(msg[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            return .{
                .header_offset = header_offset,
                .body_offset = pos,
                .body_len = current_len,
            };
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

/// Build a Certificate message carrying a leaf-first DER certificate chain.
///
/// Every entry is emitted with empty per-certificate extensions. `null` means
/// the chain is empty, an entry is empty or exceeds the TLS 24-bit vector
/// limit, or the output buffer cannot hold the complete message.
pub fn buildCertificateChain(buf: []u8, cert_chain_der: []const []const u8) ?usize {
    if (cert_chain_der.len == 0 or buf.len < 8) return null;

    var p: usize = 0;
    buf[p] = @backingInt(HandshakeType.certificate);
    p += 1;
    p += 3; // handshake message length placeholder
    buf[p] = 0; // certificate_request_context: empty
    p += 1;
    const list_start = p;
    p += 3; // certificate_list length placeholder

    for (cert_chain_der) |cert_der| {
        if (cert_der.len == 0) return null;
        if (cert_der.len > 0xFF_FF_FF) return null;
        const entry_len = std.math.add(usize, cert_der.len, 5) catch return null;
        const next = std.math.add(usize, p, entry_len) catch return null;
        if (next > buf.len) return null;

        buf[p] = @truncate(cert_der.len >> 16);
        buf[p + 1] = @truncate(cert_der.len >> 8);
        buf[p + 2] = @truncate(cert_der.len);
        p += 3;
        @memcpy(buf[p..][0..cert_der.len], cert_der);
        p += cert_der.len;
        writeU16(buf[p..], 0); // certificate-entry extensions
        p += 2;
    }

    const list_len = p - (list_start + 3);
    if (list_len > 0xFF_FF_FF) return null;
    buf[list_start] = @truncate(list_len >> 16);
    buf[list_start + 1] = @truncate(list_len >> 8);
    buf[list_start + 2] = @truncate(list_len);

    const message_len = p - 4;
    if (message_len > 0xFF_FF_FF) return null;
    buf[1] = @truncate(message_len >> 16);
    buf[2] = @truncate(message_len >> 8);
    buf[3] = @truncate(message_len);
    return p;
}

/// Build a Certificate message carrying a single DER certificate.
pub fn buildCertificate(buf: []u8, cert_der: []const u8) usize {
    return buildCertificateChain(buf, &.{cert_der}).?;
}

test "buildCertificateChain encodes every configured certificate" {
    const leaf = [_]u8{ 0x01, 0x02 };
    const issuer = [_]u8{ 0xa0, 0xb1, 0xc2 };
    var buf: [64]u8 = undefined;
    const len = buildCertificateChain(&buf, &.{ &leaf, &issuer }) orelse return error.TestUnexpectedResult;

    const expected = [_]u8{
        @backingInt(HandshakeType.certificate), 0, 0,    19,
        0,                                      0, 0,    15,
        0,                                      0, 2,    0x01,
        0x02,                                   0, 0,    0,
        0,                                      3, 0xa0, 0xb1,
        0xc2,                                   0, 0,
    };
    try std.testing.expectEqual(expected.len, len);
    try std.testing.expectEqualSlices(u8, &expected, buf[0..len]);
}

test "buildCertificateChain rejects empty and oversized output" {
    var empty_buf: [8]u8 = undefined;
    try std.testing.expect(buildCertificateChain(&empty_buf, &.{}) == null);

    const empty_leaf = [_]u8{};
    var empty_leaf_buf: [16]u8 = undefined;
    try std.testing.expect(buildCertificateChain(&empty_leaf_buf, &.{&empty_leaf}) == null);

    const leaf = [_]u8{0x01};
    var too_small: [8]u8 = undefined;
    try std.testing.expect(buildCertificateChain(&too_small, &.{&leaf}) == null);
}

test "buildCertificateChain writes multi-byte vector lengths" {
    const leaf = @as([300]u8, @splat(0xaa));
    var buf: [400]u8 = undefined;
    const len = buildCertificateChain(&buf, &.{&leaf}) orelse return error.TestUnexpectedResult;

    try std.testing.expectEqual(@as(usize, 313), len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 53 }, buf[1..4]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 49 }, buf[5..8]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 44 }, buf[8..11]);
}

test "Tls13Handshake validates supplied certificate entries to a trust anchor" {
    const pem = @embedFile("../quic/testdata/quicz-echo-ca.pem");
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const begin = std.mem.indexOf(u8, pem, begin_marker) orelse return error.TestUnexpectedResult;
    const encoded_start = begin + begin_marker.len;
    const encoded_end = std.mem.indexOfPos(u8, pem, encoded_start, end_marker) orelse return error.TestUnexpectedResult;
    const encoded = std.mem.trim(u8, pem[encoded_start..encoded_end], " \t\r\n");
    var der_storage: [512]u8 = undefined;
    const decoder = std.base64.standard.decoderWithIgnore("\r\n");
    const der_len = try decoder.decode(&der_storage, encoded);
    const der = der_storage[0..der_len];

    const now_sec: i64 = 1_800_000_000;
    var bundle = Certificate.Bundle.empty;
    defer bundle.deinit(std.testing.allocator);
    try bundle.bytes.appendSlice(std.testing.allocator, der);
    try bundle.parseCert(std.testing.allocator, 0, now_sec);

    var certificate_message: [2048]u8 = undefined;
    const certificate_len = buildCertificateChain(&certificate_message, &.{ der, der }) orelse return error.TestUnexpectedResult;
    var handshake = Tls13Handshake.initClient(.{
        .server_name = "localhost",
        .skip_cert_verify = false,
        .now_sec = now_sec,
        .ca_bundle = &bundle,
    }, &.{});
    handshake.provideData(certificate_message[0..certificate_len]);
    try std.testing.expect(std.meta.activeTag(try handshake.clientProcessCertificate()) == ._continue);
    try std.testing.expectEqualSlices(u8, der, handshake.server_cert[0..handshake.server_cert_len]);
}

test "nextCertificateEntry rejects truncated extensions" {
    const malformed = [_]u8{ 0, 0, 1, 0xaa, 0 };
    var pos: usize = 0;
    try std.testing.expectError(error.DecodeError, Tls13Handshake.nextCertificateEntry(&malformed, &pos, malformed.len));
}

test "nextCertificateEntry rejects empty certificate entries" {
    const malformed = [_]u8{ 0, 0, 0, 0, 0 };
    var pos: usize = 0;
    try std.testing.expectError(error.DecodeError, Tls13Handshake.nextCertificateEntry(&malformed, &pos, malformed.len));
}

test "nextCertificateEntry skips per-entry extensions" {
    const certificate_entry = [_]u8{ 0, 0, 1, 0xaa, 0, 5, 0x12, 0x34, 0, 1, 0xbb };
    var pos: usize = 0;
    const cert_der = try Tls13Handshake.nextCertificateEntry(&certificate_entry, &pos, certificate_entry.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{0xaa}, cert_der);
    try std.testing.expectEqual(certificate_entry.len, pos);
}

test "nextCertificateEntry rejects malformed per-entry extension vectors" {
    const malformed = [_]u8{ 0, 0, 1, 0xaa, 0, 3, 0x12, 0x34, 0 };
    var pos: usize = 0;
    try std.testing.expectError(error.DecodeError, Tls13Handshake.nextCertificateEntry(&malformed, &pos, malformed.len));
}

test "nextCertificateEntry rejects duplicate per-entry extension types" {
    const malformed = [_]u8{ 0, 0, 1, 0xaa, 0, 8, 0xaa, 0xaa, 0, 0, 0xaa, 0xaa, 0, 0 };
    var pos: usize = 0;
    try std.testing.expectError(error.DecodeError, Tls13Handshake.nextCertificateEntry(&malformed, &pos, malformed.len));
}

test "Tls13Handshake rejects malformed certificate chains when verification is skipped" {
    const malformed = [_]u8{
        @backingInt(HandshakeType.certificate), 0, 0, 9,
        0,                                      0, 0, 5,
        0,                                      0, 1, 0xaa,
        0,
    };
    var handshake = Tls13Handshake.initClient(.{}, &.{});
    handshake.provideData(&malformed);
    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificate());
}

test "Tls13Handshake rejects empty leaf certificate when verification is skipped" {
    const malformed = [_]u8{
        @backingInt(HandshakeType.certificate), 0, 0, 9,
        0,                                      0, 0, 5,
        0,                                      0, 0, 0,
        0,
    };
    var handshake = Tls13Handshake.initClient(.{}, &.{});
    handshake.provideData(&malformed);
    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificate());
}

test "Tls13Handshake rejects invalid certificate without committing parsed leaf state" {
    const invalid_der = [_]u8{0xaa};
    var certificate_message: [64]u8 = undefined;
    const certificate_len = buildCertificate(&certificate_message, &invalid_der);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = false }, &.{});
    handshake.state = .client_wait_certificate;
    handshake.server_cert[0] = 0xde;
    handshake.server_cert[1] = 0xad;
    handshake.server_cert_len = 2;
    const transcript_before = handshake.transcript.current();
    handshake.provideData(certificate_message[0..certificate_len]);

    try std.testing.expectError(error.BadCertificate, handshake.clientProcessCertificate());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, handshake.server_cert[0..handshake.server_cert_len]);
    try std.testing.expectEqualSlices(u8, &transcript_before, &handshake.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_certificate, handshake.state);
}

test "Tls13Handshake rejects malformed certificate DER length without committing parsed leaf state" {
    const invalid_der = [_]u8{ 0x30, 0x82 };
    var certificate_message: [64]u8 = undefined;
    const certificate_len = buildCertificate(&certificate_message, &invalid_der);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = false }, &.{});
    handshake.state = .client_wait_certificate;
    handshake.server_cert[0] = 0xde;
    handshake.server_cert[1] = 0xad;
    handshake.server_cert_len = 2;
    const transcript_before = handshake.transcript.current();
    handshake.provideData(certificate_message[0..certificate_len]);

    try std.testing.expectError(error.BadCertificate, handshake.clientProcessCertificate());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, handshake.server_cert[0..handshake.server_cert_len]);
    try std.testing.expectEqualSlices(u8, &transcript_before, &handshake.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_certificate, handshake.state);
}

test "Tls13Handshake skips CertificateEntry extensions when verification is skipped" {
    const certificate_message = [_]u8{
        @backingInt(HandshakeType.certificate), 0, 0,    15,
        0,                                      0, 0,    11,
        0,                                      0, 1,    0xaa,
        0,                                      5, 0x12, 0x34,
        0,                                      1, 0xbb,
    };
    var handshake = Tls13Handshake.initClient(.{}, &.{});
    handshake.provideData(&certificate_message);
    try std.testing.expectEqual(Action._continue, try handshake.clientProcessCertificate());
    try std.testing.expectEqual(HandshakeState.client_wait_certificate_verify, handshake.state);
    try std.testing.expectEqualSlices(u8, &[_]u8{0xaa}, handshake.server_cert[0..handshake.server_cert_len]);
}

test "Tls13Handshake rejects non-empty server Certificate request context" {
    const cert_der = [_]u8{0x30};
    var certificate_message: [64]u8 = undefined;
    const certificate_len = buildCertificate(&certificate_message, &cert_der);
    const context_offset = 4;
    const insert_offset = context_offset + 1;
    std.mem.copyBackwards(
        u8,
        certificate_message[insert_offset + 1 .. certificate_len + 1],
        certificate_message[insert_offset..certificate_len],
    );
    certificate_message[context_offset] = 1;
    certificate_message[insert_offset] = 0xaa;
    const new_body_len = certificate_len + 1 - 4;
    certificate_message[1] = @intCast((new_body_len >> 16) & 0xFF);
    certificate_message[2] = @intCast((new_body_len >> 8) & 0xFF);
    certificate_message[3] = @intCast(new_body_len & 0xFF);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = true }, &[_]u8{});
    handshake.state = .client_wait_certificate;
    handshake.provideData(certificate_message[0 .. certificate_len + 1]);

    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificate());
}

/// Build a CertificateVerify message with a signature scheme and signature.
pub fn buildCertificateVerify(buf: []u8, scheme: u16, sig: []const u8) usize {
    var p: usize = 0;
    buf[p] = @backingInt(HandshakeType.certificate_verify);
    p += 1;
    p += 3; // length placeholder
    writeU16(buf[p..], scheme);
    p += 2;
    writeU16(buf[p..], @intCast(sig.len));
    p += 2;
    @memcpy(buf[p..][0..sig.len], sig);
    p += sig.len;
    const msg_len = p - 4;
    buf[1] = @intCast((msg_len >> 16) & 0xFF);
    buf[2] = @intCast((msg_len >> 8) & 0xFF);
    buf[3] = @intCast(msg_len & 0xFF);
    return p;
}

/// Build a Finished message carrying 32 bytes of verify_data.
pub fn buildFinished(buf: []u8, verify_data: [32]u8) usize {
    buf[0] = @backingInt(HandshakeType.finished);
    const msg_len: usize = 32;
    buf[1] = @intCast((msg_len >> 16) & 0xFF);
    buf[2] = @intCast((msg_len >> 8) & 0xFF);
    buf[3] = @intCast(msg_len & 0xFF);
    @memcpy(buf[4..36], &verify_data);
    return 36;
}

test "Tls13Handshake client completes full handshake and installs application keys" {
    const alpn_proto = "hq-interop";
    const alpn = [_][]const u8{alpn_proto};
    const peer_tp = [_]u8{ 0xAB, 0xCD, 0xEF };
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{ 0x01, 0x02 });

    // 1. ClientHello
    const ch_action = try hs.step();
    try std.testing.expect(std.meta.activeTag(ch_action) == .send_data);
    const client_hello = ch_action.send_data.data;

    // Server X25519 key pair + shared secret.
    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    const shared = try X25519.scalarmult(hs.x25519_secret, server_public);

    // Independent transcript + key schedule to predict verify_data and keys.
    var th = TranscriptHash.init();
    th.update(client_hello);
    var ks = KeySchedule.init();

    // 2. ServerHello
    var sh_buf: [128]u8 = undefined;
    const sh_len = buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true);
    const server_hello = sh_buf[0..sh_len];
    hs.provideData(server_hello);
    th.update(server_hello);
    ks.deriveHandshakeSecrets(&shared, th.current());

    try std.testing.expect(std.meta.activeTag(try hs.step()) == ._continue);
    const hs_install = try hs.step();
    try std.testing.expectEqual(EncryptionLevel.handshake, hs_install.install_keys.level);

    // 3. EncryptedExtensions (ALPN + peer transport params)
    var ee_buf: [256]u8 = undefined;
    const ee_len = buildEncryptedExtensions(&ee_buf, alpn_proto, &peer_tp);
    const ee = ee_buf[0..ee_len];
    hs.provideData(ee);
    th.update(ee);
    try std.testing.expect(std.meta.activeTag(try hs.step()) == ._continue);

    // 4. Certificate
    const cert_der = [_]u8{ 0x30, 0x82, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF };
    var cert_buf: [512]u8 = undefined;
    const cert_len = buildCertificate(&cert_buf, &cert_der);
    const cert = cert_buf[0..cert_len];
    hs.provideData(cert);
    th.update(cert);
    try std.testing.expect(std.meta.activeTag(try hs.step()) == ._continue);

    // 5. CertificateVerify
    const sig_scheme: u16 = 0x0807; // ed25519
    const sig_bytes = @as([64]u8, @splat(0x42));
    var cv_buf: [256]u8 = undefined;
    const cv_len = buildCertificateVerify(&cv_buf, sig_scheme, &sig_bytes);
    const cv = cv_buf[0..cv_len];
    hs.provideData(cv);
    th.update(cv);
    try std.testing.expect(std.meta.activeTag(try hs.step()) == ._continue);

    // Captured peer state along the way.
    try std.testing.expectEqualStrings(alpn_proto, hs.negotiated_alpn[0..hs.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &peer_tp, hs.peer_tp[0..hs.peer_tp_len]);
    try std.testing.expectEqualSlices(u8, &cert_der, hs.server_cert[0..hs.server_cert_len]);
    try std.testing.expectEqual(sig_scheme, hs.cert_verify_scheme);
    try std.testing.expectEqualSlices(u8, &sig_bytes, hs.cert_verify_sig[0..hs.cert_verify_sig_len]);

    // 6. Server Finished (correct verify_data over transcript up to CV).
    const server_verify = KeySchedule.computeFinishedVerifyData(
        ks.server_handshake_traffic_secret,
        th.current(),
    );
    var sf_buf: [64]u8 = undefined;
    const sf_len = buildFinished(&sf_buf, server_verify);
    const server_finished = sf_buf[0..sf_len];
    hs.provideData(server_finished);
    th.update(server_finished); // app secrets derive from here
    try std.testing.expect(std.meta.activeTag(try hs.step()) == ._continue);

    // 7. Client sends its Finished at the Handshake level.
    const cf_action = try hs.step();
    try std.testing.expect(std.meta.activeTag(cf_action) == .send_data);
    try std.testing.expectEqual(EncryptionLevel.handshake, cf_action.send_data.level);
    const client_finished = cf_action.send_data.data;
    try std.testing.expectEqual(@as(usize, 36), client_finished.len);

    // Client verify_data uses the client handshake secret over the transcript
    // up to (not including) the client Finished — i.e. through server Finished.
    const expected_cf = KeySchedule.computeFinishedVerifyData(
        ks.client_handshake_traffic_secret,
        th.current(),
    );
    try std.testing.expectEqualSlices(u8, &expected_cf, client_finished[4..36]);

    // 8. Application keys are installed next.
    const app_install = try hs.step();
    try std.testing.expectEqual(EncryptionLevel.application, app_install.install_keys.level);
    ks.deriveAppSecrets(th.current());
    const expected_seal = KeySchedule.deriveQuicKeys(ks.client_app_traffic_secret);
    const expected_open = KeySchedule.deriveQuicKeys(ks.server_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &expected_seal.key, &app_install.install_keys.seal.key);
    try std.testing.expectEqualSlices(u8, &expected_seal.iv, &app_install.install_keys.seal.iv);
    try std.testing.expectEqualSlices(u8, &expected_seal.hp, &app_install.install_keys.seal.hp);
    try std.testing.expectEqualSlices(u8, &expected_open.key, &app_install.install_keys.open.key);
    try std.testing.expectEqualSlices(u8, &expected_open.iv, &app_install.install_keys.open.iv);
    try std.testing.expectEqualSlices(u8, &expected_open.hp, &app_install.install_keys.open.hp);

    // 9. Handshake complete.
    try std.testing.expect(std.meta.activeTag(try hs.step()) == .complete);
    try std.testing.expect(hs.isComplete());
}

test "Tls13Handshake client rejects unoffered server ALPN" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{});

    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    hs.provideData(ee_buf[0..buildEncryptedExtensions(&ee_buf, "other-proto", &[_]u8{})]);
    try std.testing.expectError(error.NoApplicationProtocol, hs.step());
}

test "Tls13Handshake client rejects unsolicited server ALPN" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    hs.provideData(ee_buf[0..buildEncryptedExtensions(&ee_buf, "hq-interop", &[_]u8{})]);
    try std.testing.expectError(error.NoApplicationProtocol, hs.step());
}

test "Tls13Handshake client rejects missing ALPN selection when offered" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{});

    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    hs.provideData(ee_buf[0..buildEncryptedExtensions(&ee_buf, "", &[_]u8{})]);
    try std.testing.expectError(error.NoApplicationProtocol, hs.step());
}

test "Tls13Handshake client rejects empty EncryptedExtensions ALPN without committing parsed state" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{});
    hs.state = .client_wait_encrypted_extensions;
    @memcpy(hs.negotiated_alpn[0..3], "old");
    hs.negotiated_alpn_len = 3;
    hs.peer_tp[0] = 0xde;
    hs.peer_tp[1] = 0xad;
    hs.peer_tp_len = 2;
    hs.peer_tp_available = true;
    const transcript_before = hs.transcript.current();

    var ee_buf: [256]u8 = undefined;
    const ee_len = buildEncryptedExtensions(&ee_buf, "hq-interop", &[_]u8{ 0x01, 0x02, 0x03 });
    const alpn_ext = try encryptedExtensionsExtension(ee_buf[0..ee_len], @backingInt(ExtType.alpn));
    try std.testing.expect(alpn_ext.body_len >= 3);
    ee_buf[alpn_ext.body_offset + 2] = 0;
    hs.provideData(ee_buf[0..ee_len]);

    try std.testing.expectError(error.DecodeError, hs.clientProcessEncryptedExtensions());
    try std.testing.expectEqualStrings("old", hs.negotiated_alpn[0..hs.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, hs.peer_tp[0..hs.peer_tp_len]);
    try std.testing.expect(hs.peer_tp_available);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
}

test "Tls13Handshake client rejects malformed EncryptedExtensions ALPN list length without committing parsed state" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{});
    hs.state = .client_wait_encrypted_extensions;
    @memcpy(hs.negotiated_alpn[0..3], "old");
    hs.negotiated_alpn_len = 3;
    hs.peer_tp[0] = 0xde;
    hs.peer_tp[1] = 0xad;
    hs.peer_tp_len = 2;
    hs.peer_tp_available = true;
    const transcript_before = hs.transcript.current();

    var ee_buf: [256]u8 = undefined;
    const ee_len = buildEncryptedExtensions(&ee_buf, "hq-interop", &[_]u8{ 0x01, 0x02, 0x03 });
    const alpn_ext = try encryptedExtensionsExtension(ee_buf[0..ee_len], @backingInt(ExtType.alpn));
    try std.testing.expect(alpn_ext.body_len >= 3);
    writeU16(ee_buf[alpn_ext.body_offset..][0..2], @as(u16, @intCast(alpn_ext.body_len - 1)));
    hs.provideData(ee_buf[0..ee_len]);

    try std.testing.expectError(error.DecodeError, hs.clientProcessEncryptedExtensions());
    try std.testing.expectEqualStrings("old", hs.negotiated_alpn[0..hs.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, hs.peer_tp[0..hs.peer_tp_len]);
    try std.testing.expect(hs.peer_tp_available);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
}

test "Tls13Handshake client rejects EncryptedExtensions without transport parameters" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});

    const encrypted_extensions = [_]u8{
        @backingInt(HandshakeType.encrypted_extensions),
        0,
        0,
        2,
        0,
        0,
    };
    hs.provideData(&encrypted_extensions);
    try std.testing.expectError(error.MissingExtension, hs.clientProcessEncryptedExtensions());
}

test "Tls13Handshake client rejects duplicate known EncryptedExtensions extensions" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensions(&ee_buf, "", &[_]u8{ 0x01, 0x02, 0x03 });
    const encrypted_extensions = try appendDuplicateEncryptedExtensionsExtension(
        &ee_buf,
        base_len,
        @backingInt(ExtType.quic_transport_parameters),
    );
    hs.provideData(encrypted_extensions);
    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client accepts EncryptedExtensions supported_groups" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensions(&ee_buf, "", &[_]u8{});
    const groups = [_]u8{ 0, 6, 0, 29, 0, 23, 0, 24 };
    const extensions = try appendEncryptedExtensionsRawExtension(&ee_buf, base_len, @backingInt(ExtType.supported_groups), &groups);
    hs.provideData(extensions);

    try std.testing.expectEqual(Action._continue, try hs.step());
    try std.testing.expectEqual(HandshakeState.client_wait_certificate_or_request, hs.state);
}

test "Tls13Handshake client rejects oversized EncryptedExtensions supported_groups length" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    hs.state = .client_wait_encrypted_extensions;

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensions(&ee_buf, "", &[_]u8{});
    var groups: [2]u8 = undefined;
    writeU16(&groups, std.math.maxInt(u16) - 1);
    const extensions = try appendEncryptedExtensionsRawExtension(&ee_buf, base_len, @backingInt(ExtType.supported_groups), &groups);
    hs.provideData(extensions);

    try std.testing.expectError(error.DecodeError, hs.step());
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expect(!hs.peer_tp_available);
}

test "Tls13Handshake client rejects unrequested EncryptedExtensions extension" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensions(&ee_buf, "", &[_]u8{});
    const encrypted_extensions = try appendEncryptedExtensionsRawExtension(&ee_buf, base_len, 0xaaaa, &[_]u8{});
    hs.provideData(encrypted_extensions);

    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects EncryptedExtensions early_data without a matching ClientHello offer" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{}, &[_]u8{}, psk);
    hs.state = .client_wait_encrypted_extensions;
    hs.psk_selected = true;
    hs.session_ticket_len = 4;
    hs.session_ticket_allows_early_data = true;
    hs.client_offered_early_data = false;

    var ee_buf: [256]u8 = undefined;
    const ee_len = buildEncryptedExtensionsWithEarlyData(&ee_buf, "", &[_]u8{ 0x01, 0x02, 0x03 }, true);
    hs.provideData(ee_buf[0..ee_len]);

    try std.testing.expectError(error.DecodeError, hs.clientProcessEncryptedExtensions());
    try std.testing.expect(!hs.server_accepted_early_data);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expect(!hs.peer_tp_available);
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
}

test "Tls13Handshake client rejects EncryptedExtensions extension without committing parsed state" {
    const alpn = [_][]const u8{"hq-interop"};
    const psk = @as([secret_len]u8, @splat(0xab));
    var hs = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &[_]u8{}, psk);
    hs.state = .client_wait_encrypted_extensions;
    hs.psk_selected = true;
    hs.session_ticket_len = 4;
    hs.session_ticket_allows_early_data = true;
    hs.client_offered_early_data = true;
    @memcpy(hs.negotiated_alpn[0..3], "old");
    hs.negotiated_alpn_len = 3;
    hs.peer_tp[0] = 0xde;
    hs.peer_tp[1] = 0xad;
    hs.peer_tp_len = 2;
    hs.peer_tp_available = true;
    const transcript_before = hs.transcript.current();

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensionsWithEarlyData(&ee_buf, "hq-interop", &[_]u8{ 0x01, 0x02, 0x03 }, true);
    const encrypted_extensions = try appendEncryptedExtensionsRawExtension(&ee_buf, base_len, 0xaaaa, &[_]u8{});
    hs.provideData(encrypted_extensions);

    try std.testing.expectError(error.DecodeError, hs.clientProcessEncryptedExtensions());
    try std.testing.expectEqualStrings("old", hs.negotiated_alpn[0..hs.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, hs.peer_tp[0..hs.peer_tp_len]);
    try std.testing.expect(hs.peer_tp_available);
    try std.testing.expect(!hs.server_accepted_early_data);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
}

test "Tls13Handshake client rejects oversized EncryptedExtensions transport parameters without committing parsed state" {
    const alpn = [_][]const u8{"hq-interop"};
    var hs = Tls13Handshake.initClient(.{ .alpn = &alpn }, &[_]u8{});
    hs.state = .client_wait_encrypted_extensions;
    @memcpy(hs.negotiated_alpn[0..3], "old");
    hs.negotiated_alpn_len = 3;
    hs.peer_tp[0] = 0xde;
    hs.peer_tp[1] = 0xad;
    hs.peer_tp_len = 2;
    hs.peer_tp_available = true;
    const transcript_before = hs.transcript.current();

    var peer_tp: [1025]u8 = undefined;
    @memset(&peer_tp, 0xaa);
    var ee_buf: [2048]u8 = undefined;
    const ee_len = buildEncryptedExtensions(&ee_buf, "hq-interop", &peer_tp);
    hs.provideData(ee_buf[0..ee_len]);

    try std.testing.expectError(error.DecodeError, hs.clientProcessEncryptedExtensions());
    try std.testing.expectEqualStrings("old", hs.negotiated_alpn[0..hs.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, hs.peer_tp[0..hs.peer_tp_len]);
    try std.testing.expect(hs.peer_tp_available);
    try std.testing.expect(!hs.server_encrypted_extensions_processed);
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_encrypted_extensions, hs.state);
}

test "Tls13Handshake server rejects oversized local transport parameters without committing EncryptedExtensions" {
    var tp: [1025]u8 = undefined;
    @memset(&tp, 0xaa);
    var hs = Tls13Handshake.initServer(.{}, &tp);
    hs.state = .server_send_encrypted_extensions;
    hs.out_len = 7;
    const transcript_before = hs.transcript.current();

    try std.testing.expectError(error.DecodeError, hs.serverBuildEncryptedExtensions());
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(@as(usize, 7), hs.out_len);
    try std.testing.expectEqual(HandshakeState.server_send_encrypted_extensions, hs.state);
}

test "Tls13Handshake server rejects oversized EncryptedExtensions ALPN output" {
    var hs = Tls13Handshake.initServer(.{}, &[_]u8{});
    @memset(&hs.negotiated_alpn, 'a');
    hs.negotiated_alpn_len = hs.negotiated_alpn.len;

    try std.testing.expectError(error.DecodeError, hs.serverBuildEncryptedExtensions());
}

test "Tls13Handshake client rejects trailing bytes after EncryptedExtensions extensions" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step();

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step();
    _ = try hs.step();

    var ee_buf: [256]u8 = undefined;
    const base_len = buildEncryptedExtensions(&ee_buf, "", &[_]u8{});
    const encrypted_extensions = try appendTrailingHandshakeByte(&ee_buf, base_len, 0xaa);
    hs.provideData(encrypted_extensions);
    try std.testing.expectError(error.DecodeError, hs.step());
}

test "Tls13Handshake client rejects server Finished with wrong verify_data" {
    var hs = Tls13Handshake.initClient(.{}, &[_]u8{});
    _ = try hs.step(); // ClientHello

    var server_secret: [32]u8 = undefined;
    secureRandomBytes(&server_secret);
    const server_public = X25519.recoverPublicKey(server_secret);
    var sh_buf: [128]u8 = undefined;
    hs.provideData(sh_buf[0..buildServerHello(&sh_buf, server_public, cipher_aes_128_gcm_sha256, true, true)]);
    _ = try hs.step(); // _continue
    _ = try hs.step(); // install_keys(handshake)

    var buf: [512]u8 = undefined;
    hs.provideData(buf[0..buildEncryptedExtensions(&buf, "", &[_]u8{})]);
    _ = try hs.step();
    hs.provideData(buf[0..buildCertificate(&buf, &[_]u8{0x30})]);
    _ = try hs.step();
    hs.provideData(buf[0..buildCertificateVerify(&buf, 0x0807, &[_]u8{0x01})]);
    _ = try hs.step();

    // Wrong verify_data (all zeros) — must not match the real one.
    const bad: [32]u8 = @as([32]u8, @splat(0));
    var fin_buf: [64]u8 = undefined;
    const transcript_before = hs.transcript.current();
    hs.provideData(fin_buf[0..buildFinished(&fin_buf, bad)]);
    try std.testing.expectError(error.BadFinished, hs.step());
    try std.testing.expectEqualSlices(u8, &transcript_before, &hs.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_finished, hs.state);
    try std.testing.expect(!hs.key_schedule.app_secret_derived);
    try std.testing.expect(!hs.pending_install_app);
    try std.testing.expect(!hs.isComplete());
}

test "Tls13Handshake client rejects CertificateVerify with trailing bytes" {
    var cv_buf: [64]u8 = undefined;
    const base_len = buildCertificateVerify(&cv_buf, 0x0807, &[_]u8{0x01});
    cv_buf[base_len] = 0xaa;
    const new_body_len = base_len + 1 - 4;
    cv_buf[1] = @intCast((new_body_len >> 16) & 0xFF);
    cv_buf[2] = @intCast((new_body_len >> 8) & 0xFF);
    cv_buf[3] = @intCast(new_body_len & 0xFF);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = true }, &[_]u8{});
    handshake.state = .client_wait_certificate_verify;
    handshake.provideData(cv_buf[0 .. base_len + 1]);

    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificateVerify());
}

test "Tls13Handshake client rejects empty CertificateVerify signature" {
    var cv_buf: [64]u8 = undefined;
    const cv_len = buildCertificateVerify(&cv_buf, 0x0807, &[_]u8{});

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = true }, &[_]u8{});
    handshake.state = .client_wait_certificate_verify;
    handshake.provideData(cv_buf[0..cv_len]);

    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificateVerify());
}

test "Tls13Handshake client rejects unsupported CertificateVerify signature scheme" {
    var cv_buf: [64]u8 = undefined;
    const cv_len = buildCertificateVerify(&cv_buf, 0x0000, &[_]u8{0xaa});

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = true }, &[_]u8{});
    handshake.state = .client_wait_certificate_verify;
    handshake.provideData(cv_buf[0..cv_len]);

    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, handshake.clientProcessCertificateVerify());
}

test "Tls13Handshake client rejects oversized CertificateVerify signature" {
    const oversized_sig = @as([1025]u8, @splat(0xaa));
    var cv_buf: [1100]u8 = undefined;
    const cv_len = buildCertificateVerify(&cv_buf, 0x0807, &oversized_sig);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = true }, &[_]u8{});
    handshake.state = .client_wait_certificate_verify;
    handshake.provideData(cv_buf[0..cv_len]);

    try std.testing.expectError(error.DecodeError, handshake.clientProcessCertificateVerify());
}

test "Tls13Handshake client rejects CertificateVerify without committing parsed signature state" {
    const sig = @as([Ed25519.Signature.encoded_length]u8, @splat(0xaa));
    var cv_buf: [128]u8 = undefined;
    const cv_len = buildCertificateVerify(&cv_buf, 0x0807, &sig);

    var handshake = Tls13Handshake.initClient(.{ .skip_cert_verify = false }, &[_]u8{});
    handshake.state = .client_wait_certificate_verify;
    handshake.cert_verify_scheme = 0x0403;
    handshake.cert_verify_sig[0] = 0xde;
    handshake.cert_verify_sig[1] = 0xad;
    handshake.cert_verify_sig_len = 2;
    const transcript_before = handshake.transcript.current();
    handshake.provideData(cv_buf[0..cv_len]);

    try std.testing.expectError(error.BadCertificate, handshake.clientProcessCertificateVerify());
    try std.testing.expectEqual(@as(u16, 0x0403), handshake.cert_verify_scheme);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, handshake.cert_verify_sig[0..handshake.cert_verify_sig_len]);
    try std.testing.expectEqualSlices(u8, &transcript_before, &handshake.transcript.current());
    try std.testing.expectEqual(HandshakeState.client_wait_certificate_verify, handshake.state);
}

// ─── Tests for CertificateVerify signature verification ─────────────

/// Build the TLS 1.3 server CertificateVerify signed content over a fixed
/// transcript hash for use in signature tests.
pub fn certVerifySignedContent(transcript_hash: [32]u8) [130]u8 {
    const label = "TLS 1.3, server CertificateVerify";
    var signed: [64 + label.len + 1 + 32]u8 = undefined;
    @memset(signed[0..64], 0x20);
    @memcpy(signed[64..][0..label.len], label);
    signed[64 + label.len] = 0x00;
    @memcpy(signed[64 + label.len + 1 ..][0..32], &transcript_hash);
    return signed;
}

// Independent 2048-bit RSA test key. It is only used to verify the TLS
// CertificateVerify implementation against QUICZ's existing RSA-PSS verifier.
const rsa_test_private_key_base64 = "MIIEpAIBAAKCAQEAzhh0V9bgIhOHjilyOLYV1C2DiVw+NsYTNlMkqO+FRdKyDd3GKaPWXxQnKRhhYgAhcMvf2Mom19OXmzO3k/CgwHAYAJ1CVMeqv1lYquP2j/uly3WXHdvAtnIUpx/ticGFbHV9XSbvMBgRygbmgl/zwVO2i9ymev8i9U9OdHLRu0G7kFIkNjH4kD4JiuEeuoTLb6LPGpVYjgRzY9XRlU0gMNzWZxWTG4vrL2buqsHMjhJ8YKYFeoWe69VeN5ho0esnLreFjtzsRFzrc3EUCrerP7m1zcYtNpwZKrKU/TBYazbMNfXjf1LhxFJCGp35AEy4Pk/R15rReyvJ82jFpFFUiQIDAQABAoIBACGPeeKT6wuhgoFz3lW90PAsOS81BiyFNLuz7lRULK+iD7ySUKKXO2FgNsBKaBE9VDS5/kmfIZQjsJxlX4+Hr6Wmm0H+Wb7UhMmEExxA4vWvVOA81c7W6hrLmPFeEaBNEx0GRNPWczyxrrPnS8IPPfJNX3yHAdUlltu7flsYF28WikoUFPV02L15042rdikCzFYKDoJEhLj8sAB+6oYzUPWxfdqWfJDOq0WXCvyPMevPFXPlHsIlE0Q/2QyN9iEopewqCacbhvuysHLYT++osXViA7yXIjQI5FXw2FuXPU+fmTMX1QjbTHtT8A2z1YRWZuCyy+o0GCX/YjxS52FZdsECgYEA7cwjtjdyNf0LFUtyh/eRK4NaGRi2oy9S4JwjnHKEyUnHn90MiXpIXyxi3kw2YmFDHZX0MSY9DzEz0iKCnUB2v7Y3aQbTEQ9HPzEtkVYQHyPC98aKrTqypDQ4uPWtEG1E75WB9Q8Kf9oRztx7jY1U/0KW4+DNfX+MH6zTEykNy6MCgYEA3d8WRdmrE+L4NO543B+eSoFumU9Tmi3qi44mnvG0+jBU1xCl1/GYFClXViLPYp5kpDCIssN+7rCTy387WBAkBLdyJ6Jlodi9GwvvxhCPuXHagWuHhdtn6asgFtZlIXJQESTXhss8vXx4+xJJfa0FRUlnQnlL7aXakvdloeAvYeMCgYEA10LaeRLMIq9EHyzDKu4izd8D6oACpMosHgN6AR9xsL1HJiH2PWUiqnUFsvIOsRQWq2uZN/zDfUMvA+QVlMBMPtN2aW6yFllcR4n/E/dydJ3s2lsyIgpmuFpFlrlexuYDZ1ZR5EKPYJlJUZcpiUQNU102NmbD3f1eHTZXhJq/UD0CgYAlHw8l7q497IqkqIWWJsAgLRmpEumk8Su937G8hCpIdc+sD///ak+MiAIxyi8yi9fA1NH6PtU88FQ6BvaR3Fl6ZIr38Kbadl3laZDbbafuWgs5/hi1n6j6IoSC7aoL94lH5QceaWCnP20qbLvZCBrKpeZd69d1UnuIfVYGyHCFCwKBgQDQycEzQttlizltcpp7quvGUAcF7Ju1PomBwh31N8Lvxn/rzYmPRAGSy2SkkXYBmHxx5NWjZpwUNlyczlcBCF/PCzS5fdx5cFhC2zcfL5xVPrdfvbqGSOKVuia6orf4OlMv+oSt3Of+y+wB85xM1ODAIkFL05CJJ8dzittKSAwD3w==";
const rsa_test_public_key_base64 = "MIIBCgKCAQEAzhh0V9bgIhOHjilyOLYV1C2DiVw+NsYTNlMkqO+FRdKyDd3GKaPWXxQnKRhhYgAhcMvf2Mom19OXmzO3k/CgwHAYAJ1CVMeqv1lYquP2j/uly3WXHdvAtnIUpx/ticGFbHV9XSbvMBgRygbmgl/zwVO2i9ymev8i9U9OdHLRu0G7kFIkNjH4kD4JiuEeuoTLb6LPGpVYjgRzY9XRlU0gMNzWZxWTG4vrL2buqsHMjhJ8YKYFeoWe69VeN5ho0esnLreFjtzsRFzrc3EUCrerP7m1zcYtNpwZKrKU/TBYazbMNfXjf1LhxFJCGp35AEy4Pk/R15rReyvJ82jFpFFUiQIDAQAB";

fn decodeRsaTestPrivateKey() !struct { bytes: [2048]u8, len: usize } {
    var bytes: [2048]u8 = undefined;
    const len = try std.base64.standard.decoderWithIgnore("").decode(&bytes, rsa_test_private_key_base64);
    return .{ .bytes = bytes, .len = len };
}

fn decodeRsaTestPublicKey() !struct { bytes: [512]u8, len: usize } {
    var bytes: [512]u8 = undefined;
    const len = try std.base64.standard.decoderWithIgnore("").decode(&bytes, rsa_test_public_key_base64);
    return .{ .bytes = bytes, .len = len };
}

test "Tls13Handshake server emits a valid RSA-PSS CertificateVerify" {
    const private_key = try decodeRsaTestPrivateKey();
    const public_key = try decodeRsaTestPublicKey();
    var server = Tls13Handshake.initServer(.{
        .private_key_bytes = private_key.bytes[0..private_key.len],
        .private_key_algorithm = .rsa_pss_rsae_sha256,
    }, &.{});
    server.state = .server_send_certificate_verify;
    const signed = certVerifySignedContent(server.transcript.current());
    const action = try server.step();
    const data = switch (action) {
        .send_data => |send_data| send_data.data,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(sig_rsa_pss_rsae_sha256, readU16(data[4..]));
    const signature_len = readU16(data[6..]);
    try std.testing.expectEqual(@as(usize, 256), signature_len);
    try std.testing.expectEqual(data.len, @as(usize, signature_len) + 8);
    try verifyRsaPss(Sha256, public_key.bytes[0..public_key.len], data[8..], &signed);
}

test "Tls13Handshake client emits a valid RSA-PSS CertificateVerify" {
    const private_key = try decodeRsaTestPrivateKey();
    const public_key = try decodeRsaTestPublicKey();
    var client = Tls13Handshake.initClient(.{
        .client_private_key_bytes = private_key.bytes[0..private_key.len],
        .client_private_key_algorithm = .rsa_pss_rsae_sha256,
    }, &.{});
    client.state = .client_send_certificate_verify;

    const transcript_hash = client.transcript.current();
    const label = "TLS 1.3, client CertificateVerify";
    var signed: [64 + label.len + 1 + 32]u8 = undefined;
    @memset(signed[0..64], 0x20);
    @memcpy(signed[64..][0..label.len], label);
    signed[64 + label.len] = 0;
    @memcpy(signed[64 + label.len + 1 ..][0..32], &transcript_hash);

    const action = try client.step();
    const data = switch (action) {
        .send_data => |send_data| send_data.data,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(sig_rsa_pss_rsae_sha256, readU16(data[4..]));
    const signature_len = readU16(data[6..]);
    try std.testing.expectEqual(@as(usize, 256), signature_len);
    try std.testing.expectEqual(data.len, @as(usize, signature_len) + 8);
    try verifyRsaPss(Sha256, public_key.bytes[0..public_key.len], data[8..], &signed);
}

test "verifyCertificateVerifySignature accepts a valid ECDSA P-256 signature" {
    const seed = @as([32]u8, @splat(0x11));
    const kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toUncompressedSec1();

    const th: [32]u8 = @as([32]u8, @splat(0xAB));
    const signed = certVerifySignedContent(th);

    const sig = try kp.sign(&signed, null);
    var der_buf: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der = sig.toDer(&der_buf);

    try verifyCertificateVerifySignature(&pub_key, .X9_62_id_ecPublicKey, 0x0403, der, &signed);
}

test "verifyCertificateVerifySignature accepts a valid ECDSA P-384 signature" {
    const seed = @as([48]u8, @splat(0x22));
    const kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toUncompressedSec1();

    const th: [32]u8 = @as([32]u8, @splat(0xCD));
    const signed = certVerifySignedContent(th);

    const sig = try kp.sign(&signed, null);
    var der_buf: [EcdsaP384Sha384.Signature.der_encoded_length_max]u8 = undefined;
    const der = sig.toDer(&der_buf);

    try verifyCertificateVerifySignature(&pub_key, .X9_62_id_ecPublicKey, sig_ecdsa_secp384r1_sha384, der, &signed);
}

test "Tls13Handshake server emits an ECDSA P-384 CertificateVerify" {
    const seed = @as([48]u8, @splat(0x33));
    const kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(seed);
    const private_key = kp.secret_key.bytes;

    var server = Tls13Handshake.initServer(.{
        .private_key_bytes = &private_key,
        .private_key_algorithm = .ecdsa_p384_sha384,
    }, &.{});
    server.state = .server_send_certificate_verify;
    const signed = certVerifySignedContent(server.transcript.current());
    const action = try server.step();
    const data = switch (action) {
        .send_data => |send_data| send_data.data,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(sig_ecdsa_secp384r1_sha384, readU16(data[4..]));
    const signature_len = readU16(data[6..]);
    try std.testing.expectEqual(data.len, @as(usize, signature_len) + 8);
    try verifyCertificateVerifySignature(
        &kp.public_key.toUncompressedSec1(),
        .X9_62_id_ecPublicKey,
        sig_ecdsa_secp384r1_sha384,
        data[8..],
        &signed,
    );
}

test "verifyCertificateVerifySignature rejects a tampered ECDSA P-256 signature" {
    const seed = @as([32]u8, @splat(0x11));
    const kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toUncompressedSec1();

    const th: [32]u8 = @as([32]u8, @splat(0xAB));
    const signed = certVerifySignedContent(th);

    const sig = try kp.sign(&signed, null);
    var der_buf: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der = sig.toDer(&der_buf);
    // Flip a byte in the DER signature.
    var tampered = der_buf;
    tampered[0] ^= 0xFF;
    const tampered_der = tampered[0..der.len];

    try std.testing.expectError(
        error.BadCertificateVerify,
        verifyCertificateVerifySignature(&pub_key, .X9_62_id_ecPublicKey, 0x0403, tampered_der, &signed),
    );
}

test "verifyCertificateVerifySignature accepts a valid Ed25519 signature" {
    const seed = @as([32]u8, @splat(0x22));
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toBytes();

    const th: [32]u8 = @as([32]u8, @splat(0xCD));
    const signed = certVerifySignedContent(th);

    const sig = try kp.sign(&signed, null);
    const sig_bytes = sig.toBytes();

    try verifyCertificateVerifySignature(&pub_key, .curveEd25519, 0x0807, &sig_bytes, &signed);
}

test "verifyCertificateVerifySignature rejects a tampered Ed25519 signature" {
    const seed = @as([32]u8, @splat(0x22));
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toBytes();

    const th: [32]u8 = @as([32]u8, @splat(0xCD));
    const signed = certVerifySignedContent(th);

    const sig = try kp.sign(&signed, null);
    var sig_bytes = sig.toBytes();
    sig_bytes[0] ^= 0xFF;

    try std.testing.expectError(
        error.BadCertificateVerify,
        verifyCertificateVerifySignature(&pub_key, .curveEd25519, 0x0807, &sig_bytes, &signed),
    );
}

test "verifyCertificateVerifySignature rejects a scheme/key-algorithm mismatch" {
    // Ed25519 public key + signature, but the scheme claims ECDSA P-256.
    const seed = @as([32]u8, @splat(0x22));
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pub_key = kp.public_key.toBytes();
    const sig = try kp.sign("any message", null);
    const sig_bytes = sig.toBytes();

    try std.testing.expectError(
        error.BadCertificateVerify,
        verifyCertificateVerifySignature(&pub_key, .curveEd25519, 0x0403, &sig_bytes, "any message"),
    );
}

test "verifyCertificateVerifySignature rejects an unsupported scheme" {
    try std.testing.expectError(
        error.BadCertificateVerify,
        verifyCertificateVerifySignature(&[_]u8{}, .curveEd25519, 0x0000, &[_]u8{}, "msg"),
    );
}

// ─── Tests for server-side handshake + loopback ──────────────────────

const ClientHelloExtension = struct {
    header_offset: usize,
    body_offset: usize,
    body_len: usize,
    extensions_len_offset: usize,
};

fn clientHelloExtension(msg: []const u8, ext_type: u16) !ClientHelloExtension {
    if (msg.len < 4 or msg[0] != @backingInt(HandshakeType.client_hello)) return error.TestUnexpectedResult;
    const body = msg[4..];
    var pos: usize = 0;
    if (body.len < 2 + 32 + 1) return error.TestUnexpectedResult;
    pos += 2 + 32;
    const sid_len = body[pos];
    pos += 1;
    if (pos + sid_len > body.len) return error.TestUnexpectedResult;
    pos += sid_len;
    if (pos + 2 > body.len) return error.TestUnexpectedResult;
    const cipher_suites_len = readU16(body[pos..]);
    pos += 2;
    if (pos + cipher_suites_len > body.len) return error.TestUnexpectedResult;
    pos += cipher_suites_len;
    if (pos >= body.len) return error.TestUnexpectedResult;
    const compression_methods_len = body[pos];
    pos += 1;
    if (pos + compression_methods_len > body.len) return error.TestUnexpectedResult;
    pos += compression_methods_len;
    if (pos + 2 > body.len) return error.TestUnexpectedResult;
    const extensions_len_offset = 4 + pos;
    const extensions_len = readU16(body[pos..]);
    pos += 2;
    if (pos + extensions_len > body.len) return error.TestUnexpectedResult;
    const ext_end = pos + extensions_len;
    while (pos < ext_end) {
        if (pos + 4 > ext_end) return error.TestUnexpectedResult;
        const header_offset = 4 + pos;
        const current_type = readU16(body[pos..]);
        const current_len = readU16(body[pos + 2 ..]);
        pos += 4;
        if (pos + current_len > ext_end) return error.TestUnexpectedResult;
        if (current_type == ext_type) {
            return .{
                .header_offset = header_offset,
                .body_offset = 4 + pos,
                .body_len = current_len,
                .extensions_len_offset = extensions_len_offset,
            };
        }
        pos += current_len;
    }
    return error.TestUnexpectedResult;
}

fn clientHelloBytes(config: TlsConfig, out: []u8) ![]u8 {
    var client = Tls13Handshake.initClient(config, &[_]u8{});
    const action = try client.step();
    if (std.meta.activeTag(action) != .send_data) return error.TestUnexpectedResult;
    if (action.send_data.data.len > out.len) return error.TestUnexpectedResult;
    @memcpy(out[0..action.send_data.data.len], action.send_data.data);
    return out[0..action.send_data.data.len];
}

fn clientHelloPskBytes(config: TlsConfig, psk: [secret_len]u8, out: []u8) ![]u8 {
    var client = Tls13Handshake.initClientWithPsk(config, &[_]u8{}, psk);
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    client.session_ticket_allows_early_data = true;
    const action = try client.step();
    if (std.meta.activeTag(action) != .send_data) return error.TestUnexpectedResult;
    if (action.send_data.data.len > out.len) return error.TestUnexpectedResult;
    @memcpy(out[0..action.send_data.data.len], action.send_data.data);
    return out[0..action.send_data.data.len];
}

fn refreshClientHelloPskBinder(hello: []u8, psk: [secret_len]u8) !void {
    const psk_ext = try clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key));
    if (psk_ext.body_len < 2) return error.TestUnexpectedResult;
    const identities_len = readU16(hello[psk_ext.body_offset..]);
    const binders_len_offset = psk_ext.body_offset + 2 + identities_len;
    if (binders_len_offset + 3 > psk_ext.body_offset + psk_ext.body_len) return error.TestUnexpectedResult;
    const binder_len_offset = binders_len_offset + 2;
    const binder_len = hello[binder_len_offset];
    if (binder_len != secret_len) return error.TestUnexpectedResult;
    const binder_offset = binder_len_offset + 1;
    if (binder_offset + binder_len > psk_ext.body_offset + psk_ext.body_len) return error.TestUnexpectedResult;

    var transcript = TranscriptHash.init();
    transcript.update(hello[0..binder_offset]);
    const key_schedule = KeySchedule.initWithPsk(psk);
    const binder_key = key_schedule.deriveBinderKey();
    const binder = KeySchedule.computeFinishedVerifyData(binder_key, transcript.current());
    @memcpy(hello[binder_offset..][0..binder_len], &binder);
}

fn appendClientHelloPskIdentityAndBinder(
    buf: []u8,
    msg_len: usize,
    identity: []const u8,
    obfuscated_ticket_age: u32,
    psk: [secret_len]u8,
) ![]u8 {
    if (identity.len == 0 or identity.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    var psk_ext = try clientHelloExtension(buf[0..msg_len], @backingInt(ExtType.pre_shared_key));
    const identity_entry_len = 2 + identity.len + 4;
    const identities_len = readU16(buf[psk_ext.body_offset..]);
    const identity_insert_offset = psk_ext.body_offset + 2 + identities_len;
    if (msg_len + identity_entry_len > buf.len) return error.TestUnexpectedResult;
    std.mem.copyBackwards(
        u8,
        buf[identity_insert_offset + identity_entry_len .. msg_len + identity_entry_len],
        buf[identity_insert_offset..msg_len],
    );
    writeU16(buf[identity_insert_offset..][0..2], @as(u16, @intCast(identity.len)));
    @memcpy(buf[identity_insert_offset + 2 ..][0..identity.len], identity);
    writeU32(buf[identity_insert_offset + 2 + identity.len ..][0..4], obfuscated_ticket_age);
    writeU16(buf[psk_ext.body_offset..][0..2], @as(u16, @intCast(identities_len + identity_entry_len)));
    writeU16(buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + identity_entry_len)));
    try setClientHelloBodyLen(buf, msg_len - 4 + identity_entry_len);
    var extensions_len = readU16(buf[psk_ext.extensions_len_offset..]);
    writeU16(buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + identity_entry_len)));
    var current_len = msg_len + identity_entry_len;

    psk_ext = try clientHelloExtension(buf[0..current_len], @backingInt(ExtType.pre_shared_key));
    const updated_identities_len = readU16(buf[psk_ext.body_offset..]);
    const binders_len_offset = psk_ext.body_offset + 2 + updated_identities_len;
    if (binders_len_offset + 3 > psk_ext.body_offset + psk_ext.body_len) return error.TestUnexpectedResult;
    const first_binder_len_offset = binders_len_offset + 2;
    const first_binder_len = buf[first_binder_len_offset];
    const second_binder_insert_offset = first_binder_len_offset + 1 + first_binder_len;
    const binder_entry_len = 1 + secret_len;
    if (current_len + binder_entry_len > buf.len) return error.TestUnexpectedResult;
    std.mem.copyBackwards(
        u8,
        buf[second_binder_insert_offset + binder_entry_len .. current_len + binder_entry_len],
        buf[second_binder_insert_offset..current_len],
    );
    buf[second_binder_insert_offset] = secret_len;
    @memset(buf[second_binder_insert_offset + 1 ..][0..secret_len], 0);
    const binders_len = readU16(buf[binders_len_offset..]);
    writeU16(buf[binders_len_offset..][0..2], @as(u16, @intCast(binders_len + binder_entry_len)));
    writeU16(buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + binder_entry_len)));
    try setClientHelloBodyLen(buf, current_len - 4 + binder_entry_len);
    extensions_len = readU16(buf[psk_ext.extensions_len_offset..]);
    writeU16(buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + binder_entry_len)));
    current_len += binder_entry_len;

    psk_ext = try clientHelloExtension(buf[0..current_len], @backingInt(ExtType.pre_shared_key));
    const final_identities_len = readU16(buf[psk_ext.body_offset..]);
    const final_binders_len_offset = psk_ext.body_offset + 2 + final_identities_len;
    const binder_offset = final_binders_len_offset + 2 + 1 + first_binder_len + 1;
    if (binder_offset + secret_len > psk_ext.body_offset + psk_ext.body_len) return error.TestUnexpectedResult;
    var transcript = TranscriptHash.init();
    transcript.update(buf[0..binder_offset]);
    const key_schedule = KeySchedule.initWithPsk(psk);
    const binder_key = key_schedule.deriveBinderKey();
    const binder = KeySchedule.computeFinishedVerifyData(binder_key, transcript.current());
    @memcpy(buf[binder_offset..][0..secret_len], &binder);

    return buf[0..current_len];
}

fn setClientHelloBodyLen(buf: []u8, new_body_len: usize) !void {
    if (new_body_len > 0xFF_FF_FF) return error.TestUnexpectedResult;
    buf[1] = @as(u8, @intCast(new_body_len >> 16));
    buf[2] = @as(u8, @intCast((new_body_len >> 8) & 0xFF));
    buf[3] = @as(u8, @intCast(new_body_len & 0xFF));
}

fn appendTrailingHandshakeByte(buf: []u8, msg_len: usize, byte: u8) ![]u8 {
    if (msg_len < 4 or msg_len + 1 > buf.len) return error.TestUnexpectedResult;
    buf[msg_len] = byte;
    try setClientHelloBodyLen(buf, msg_len + 1 - 4);
    return buf[0 .. msg_len + 1];
}

fn appendDuplicateClientHelloExtension(buf: []u8, msg_len: usize, ext_type: u16) ![]u8 {
    const msg = buf[0..msg_len];
    const ext = try clientHelloExtension(msg, ext_type);
    const duplicate_len = 4 + ext.body_len;
    if (msg_len + duplicate_len > buf.len) return error.TestUnexpectedResult;

    const old_body_len = msg_len - 4;
    const new_body_len = old_body_len + duplicate_len;

    std.mem.copyForwards(
        u8,
        buf[msg_len..][0..duplicate_len],
        buf[ext.header_offset..][0..duplicate_len],
    );
    try setClientHelloBodyLen(buf, new_body_len);

    const old_extensions_len = readU16(buf[ext.extensions_len_offset..]);
    const new_extensions_len = old_extensions_len + duplicate_len;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(new_extensions_len)));
    return buf[0 .. msg_len + duplicate_len];
}

fn appendClientHelloRawExtension(buf: []u8, msg_len: usize, ext_type: u16, payload: []const u8) ![]u8 {
    if (payload.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const duplicate_len = 4 + payload.len;
    if (msg_len + duplicate_len > buf.len) return error.TestUnexpectedResult;
    const ext = try clientHelloExtension(buf[0..msg_len], @backingInt(ExtType.supported_versions));

    writeU16(buf[msg_len..][0..2], ext_type);
    writeU16(buf[msg_len + 2 ..][0..2], @as(u16, @intCast(payload.len)));
    @memcpy(buf[msg_len + 4 ..][0..payload.len], payload);
    try setClientHelloBodyLen(buf, msg_len - 4 + duplicate_len);

    const old_extensions_len = readU16(buf[ext.extensions_len_offset..]);
    const new_extensions_len = old_extensions_len + duplicate_len;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(new_extensions_len)));
    return buf[0 .. msg_len + duplicate_len];
}

fn extendClientHelloExtensionBody(buf: []u8, msg_len: usize, ext_type: u16, extra: []const u8) ![]u8 {
    if (extra.len == 0 or extra.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const ext = try clientHelloExtension(buf[0..msg_len], ext_type);
    if (ext.body_len + extra.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    if (msg_len + extra.len > buf.len) return error.TestUnexpectedResult;

    std.mem.copyBackwards(
        u8,
        buf[ext.body_offset + extra.len ..][0 .. msg_len - ext.body_offset],
        buf[ext.body_offset..msg_len],
    );
    @memcpy(buf[ext.body_offset..][0..extra.len], extra);
    writeU16(buf[ext.header_offset + 2 ..][0..2], @as(u16, @intCast(ext.body_len + extra.len)));
    try setClientHelloBodyLen(buf, msg_len - 4 + extra.len);

    const old_extensions_len = readU16(buf[ext.extensions_len_offset..]);
    const new_extensions_len = old_extensions_len + extra.len;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(new_extensions_len)));
    return buf[0 .. msg_len + extra.len];
}

fn replaceClientHelloExtensionBody(buf: []u8, msg_len: usize, ext_type: u16, payload: []const u8) ![]u8 {
    if (payload.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const ext = try clientHelloExtension(buf[0..msg_len], ext_type);
    const old_total_len = 4 + ext.body_len;
    const new_total_len = 4 + payload.len;
    const ext_end = ext.header_offset + old_total_len;
    const new_msg_len = if (new_total_len >= old_total_len)
        msg_len + (new_total_len - old_total_len)
    else
        msg_len - (old_total_len - new_total_len);
    if (new_msg_len > buf.len) return error.TestUnexpectedResult;

    if (new_total_len > old_total_len) {
        const growth = new_total_len - old_total_len;
        std.mem.copyBackwards(
            u8,
            buf[ext_end + growth ..][0 .. msg_len - ext_end],
            buf[ext_end..msg_len],
        );
    } else if (new_total_len < old_total_len) {
        const shrink = old_total_len - new_total_len;
        std.mem.copyForwards(
            u8,
            buf[ext_end - shrink ..][0 .. msg_len - ext_end],
            buf[ext_end..msg_len],
        );
    }

    writeU16(buf[ext.header_offset + 2 ..][0..2], @as(u16, @intCast(payload.len)));
    @memcpy(buf[ext.body_offset..][0..payload.len], payload);
    try setClientHelloBodyLen(buf, new_msg_len - 4);

    const old_extensions_len = readU16(buf[ext.extensions_len_offset..]);
    const new_extensions_len = old_extensions_len - old_total_len + new_total_len;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(new_extensions_len)));
    return buf[0..new_msg_len];
}

fn appendClientHelloKeyShareEntry(buf: []u8, msg_len: usize, group: u16, key_exchange: []const u8) ![]u8 {
    if (key_exchange.len == 0 or key_exchange.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const ext = try clientHelloExtension(buf[0..msg_len], @backingInt(ExtType.key_share));
    if (ext.body_len < 2) return error.TestUnexpectedResult;

    const shares_len: usize = readU16(buf[ext.body_offset..]);
    if (2 + shares_len != ext.body_len) return error.TestUnexpectedResult;

    const entry_len = 4 + key_exchange.len;
    const max_u16 = std.math.maxInt(u16);
    if (shares_len + entry_len > max_u16) return error.TestUnexpectedResult;
    if (ext.body_len + entry_len > max_u16) return error.TestUnexpectedResult;
    if (msg_len + entry_len > buf.len) return error.TestUnexpectedResult;

    const insert_offset = ext.body_offset + ext.body_len;
    std.mem.copyBackwards(
        u8,
        buf[insert_offset + entry_len .. msg_len + entry_len],
        buf[insert_offset..msg_len],
    );
    writeU16(buf[insert_offset..][0..2], group);
    writeU16(buf[insert_offset + 2 ..][0..2], @as(u16, @intCast(key_exchange.len)));
    @memcpy(buf[insert_offset + 4 ..][0..key_exchange.len], key_exchange);

    writeU16(buf[ext.body_offset..][0..2], @as(u16, @intCast(shares_len + entry_len)));
    writeU16(buf[ext.header_offset + 2 ..][0..2], @as(u16, @intCast(ext.body_len + entry_len)));
    try setClientHelloBodyLen(buf, msg_len - 4 + entry_len);

    const extensions_len: usize = readU16(buf[ext.extensions_len_offset..]);
    if (extensions_len + entry_len > max_u16) return error.TestUnexpectedResult;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + entry_len)));
    return buf[0 .. msg_len + entry_len];
}

fn appendClientHelloServerNameEntry(buf: []u8, msg_len: usize, name_type: u8, name: []const u8) ![]u8 {
    if (name.len == 0 or name.len > std.math.maxInt(u16)) return error.TestUnexpectedResult;
    const ext = try clientHelloExtension(buf[0..msg_len], @backingInt(ExtType.server_name));
    if (ext.body_len < 2) return error.TestUnexpectedResult;

    const list_len: usize = readU16(buf[ext.body_offset..]);
    if (2 + list_len != ext.body_len) return error.TestUnexpectedResult;

    const entry_len = 3 + name.len;
    const max_u16 = std.math.maxInt(u16);
    if (list_len + entry_len > max_u16) return error.TestUnexpectedResult;
    if (ext.body_len + entry_len > max_u16) return error.TestUnexpectedResult;
    if (msg_len + entry_len > buf.len) return error.TestUnexpectedResult;

    const insert_offset = ext.body_offset + ext.body_len;
    std.mem.copyBackwards(
        u8,
        buf[insert_offset + entry_len .. msg_len + entry_len],
        buf[insert_offset..msg_len],
    );
    buf[insert_offset] = name_type;
    writeU16(buf[insert_offset + 1 ..][0..2], @as(u16, @intCast(name.len)));
    @memcpy(buf[insert_offset + 3 ..][0..name.len], name);

    writeU16(buf[ext.body_offset..][0..2], @as(u16, @intCast(list_len + entry_len)));
    writeU16(buf[ext.header_offset + 2 ..][0..2], @as(u16, @intCast(ext.body_len + entry_len)));
    try setClientHelloBodyLen(buf, msg_len - 4 + entry_len);

    const extensions_len: usize = readU16(buf[ext.extensions_len_offset..]);
    if (extensions_len + entry_len > max_u16) return error.TestUnexpectedResult;
    writeU16(buf[ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + entry_len)));
    return buf[0 .. msg_len + entry_len];
}

test "Tls13Handshake server rejects duplicate known ClientHello extensions" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendDuplicateClientHelloExtension(&hello_buf, base_hello.len, @backingInt(ExtType.supported_versions));

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects overflowed handshake input" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    var oversized: [16385]u8 = undefined;
    @memset(&oversized, 0);

    server.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects oversized TLS handshake message length" {
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    var oversized: [16384]u8 = undefined;
    fillOversizedHandshakeMessage(&oversized, .client_hello);

    server.provideData(&oversized);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects duplicate unknown ClientHello extensions" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const with_unknown = try appendClientHelloRawExtension(&hello_buf, base_hello.len, 0xaaaa, &[_]u8{});
    const hello = try appendClientHelloRawExtension(&hello_buf, with_unknown.len, 0xaaaa, &[_]u8{});

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server ignores trailing bytes after ClientHello extensions" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendTrailingHandshakeByte(&hello_buf, base_hello.len, 0xaa);

    // Lenient parse: bytes beyond the declared extensions total are ignored,
    // so the ClientHello still decodes (no DecodeError).
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    if (server.step()) |action| {
        _ = action;
    } else |err| {
        try std.testing.expect(err != error.DecodeError);
    }
}

test "Tls13Handshake server rejects non-empty ClientHello early_data extension" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const hello = try extendClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.early_data),
        &[_]u8{0x00},
    );

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server tolerates ClientHello early_data without PSK (ignores 0-RTT offer)" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendClientHelloRawExtension(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.early_data),
        &[_]u8{},
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);

    // RFC 9001 §4.5: a client probing 0-RTT without a PSK is tolerated; the
    // early_data offer is ignored and the handshake proceeds on the full
    // transcript (no early-data offer flags committed).
    _ = try server.step();
    try std.testing.expect(!server.peer_offered_early_data);
    try std.testing.expect(!server.peer_offered_psk);
}

test "Tls13Handshake server rejects ClientHello pre_shared_key before trailing extension" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const hello = try appendClientHelloRawExtension(&hello_buf, base_hello.len, 0xaaaa, &[_]u8{});

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects pre_shared_key without psk_key_exchange_modes" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const modes = try clientHelloExtension(hello, @backingInt(ExtType.psk_key_exchange_modes));
    writeU16(hello[modes.header_offset..][0..2], 0xaaaa);

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.MissingExtension, server.step());
}

test "Tls13Handshake server rejects duplicate ClientHello psk_key_exchange_modes entries without committing flags" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try replaceClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.psk_key_exchange_modes),
        &[_]u8{ 0x02, 0x01, 0x01 },
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_offered_psk = true;
    server.peer_offered_early_data = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expect(server.peer_offered_psk);
    try std.testing.expect(server.peer_offered_early_data);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects pre_shared_key without psk_dhe_ke mode" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const modes = try clientHelloExtension(hello, @backingInt(ExtType.psk_key_exchange_modes));
    hello[modes.body_offset + 1] = 0x00;

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.UnsupportedPskKeyExchangeMode, server.step());
}

test "Tls13Handshake server tolerates early_data without pre_shared_key" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendClientHelloRawExtension(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.early_data),
        &[_]u8{},
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    _ = try server.step();
}

test "Tls13Handshake server rejects malformed ClientHello PSK identity vector" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key));
    writeU16(hello[psk_ext.body_offset + 2 ..][0..2], 0);

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects oversized ClientHello PSK identity" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [8192]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.pre_shared_key));

    const identity_len_offset = psk_ext.body_offset + 2;
    const identity_len = readU16(hello_buf[identity_len_offset..]);
    const probe_server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const oversized_len = probe_server.peer_psk_identity.len + 1;
    const extra_len = oversized_len - identity_len;
    if (base_hello.len + extra_len > hello_buf.len) return error.TestUnexpectedResult;
    const insert_offset = identity_len_offset + 2 + identity_len;
    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + extra_len .. base_hello.len + extra_len],
        hello_buf[insert_offset..base_hello.len],
    );
    @memset(hello_buf[insert_offset..][0..extra_len], 0xee);

    writeU16(hello_buf[identity_len_offset..][0..2], @as(u16, @intCast(identity_len + extra_len)));
    const identities_len = readU16(hello_buf[psk_ext.body_offset..]);
    writeU16(hello_buf[psk_ext.body_offset..][0..2], @as(u16, @intCast(identities_len + extra_len)));
    writeU16(hello_buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + extra_len)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + extra_len);
    const extensions_len = readU16(hello_buf[psk_ext.extensions_len_offset..]);
    writeU16(hello_buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + extra_len)));
    const hello = hello_buf[0 .. base_hello.len + extra_len];

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects unselected PSK without certificate fallback" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const other_ticket = [_]u8{ 0x11, 0x22, 0x33, 0x44 };

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    try server.setServerPskIdentity(&other_ticket);
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.BadCertificate, server.step());
    try std.testing.expect(!server.peer_offered_psk);
    try std.testing.expect(!server.psk_selected);
    try std.testing.expect(!server.peer_psk_binder_valid);
    try std.testing.expect(!server.server_early_traffic_secret_derived);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects mismatched PSK identity and binder counts" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.pre_shared_key));

    const identities_len = readU16(hello_buf[psk_ext.body_offset..]);
    const second_identity = [_]u8{
        0x00, 0x01, 0xaa,
        0x00, 0x00, 0x00,
        0x00,
    };
    const insert_offset = psk_ext.body_offset + 2 + identities_len;
    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + second_identity.len .. base_hello.len + second_identity.len],
        hello_buf[insert_offset..base_hello.len],
    );
    @memcpy(hello_buf[insert_offset..][0..second_identity.len], &second_identity);

    writeU16(hello_buf[psk_ext.body_offset..][0..2], @as(u16, @intCast(identities_len + second_identity.len)));
    writeU16(hello_buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + second_identity.len)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + second_identity.len);
    const extensions_len = readU16(hello_buf[psk_ext.extensions_len_offset..]);
    writeU16(hello_buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + second_identity.len)));
    const hello = hello_buf[0 .. base_hello.len + second_identity.len];

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects ClientHello PSK binder with invalid length" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.pre_shared_key));

    const identities_len = readU16(hello_buf[psk_ext.body_offset..]);
    const binders_len_offset = psk_ext.body_offset + 2 + identities_len;
    const binder_len_offset = binders_len_offset + 2;
    const binder_end = binder_len_offset + 1 + hello_buf[binder_len_offset];
    std.mem.copyBackwards(u8, hello_buf[binder_end + 1 .. base_hello.len + 1], hello_buf[binder_end..base_hello.len]);
    hello_buf[binder_end] = 0xee;
    hello_buf[binder_len_offset] += 1;
    const binders_len = readU16(hello_buf[binders_len_offset..]);
    writeU16(hello_buf[binders_len_offset..][0..2], @as(u16, @intCast(binders_len + 1)));
    writeU16(hello_buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + 1)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + 1);
    const extensions_len = readU16(hello_buf[psk_ext.extensions_len_offset..]);
    writeU16(hello_buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + 1)));
    const hello = hello_buf[0 .. base_hello.len + 1];

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects malformed ClientHello PSK without committing parsed PSK state" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.pre_shared_key));

    const identities_len = readU16(hello_buf[psk_ext.body_offset..]);
    const binders_len_offset = psk_ext.body_offset + 2 + identities_len;
    const binder_len_offset = binders_len_offset + 2;
    const binder_end = binder_len_offset + 1 + hello_buf[binder_len_offset];
    std.mem.copyBackwards(u8, hello_buf[binder_end + 1 .. base_hello.len + 1], hello_buf[binder_end..base_hello.len]);
    hello_buf[binder_end] = 0xee;
    hello_buf[binder_len_offset] += 1;
    const binders_len = readU16(hello_buf[binders_len_offset..]);
    writeU16(hello_buf[binders_len_offset..][0..2], @as(u16, @intCast(binders_len + 1)));
    writeU16(hello_buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + 1)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + 1);
    const extensions_len = readU16(hello_buf[psk_ext.extensions_len_offset..]);
    writeU16(hello_buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + 1)));
    const hello = hello_buf[0 .. base_hello.len + 1];

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    @memcpy(server.peer_psk_identity[0..3], "old");
    server.peer_psk_identity_len = 3;
    server.peer_psk_obfuscated_ticket_age = 0x01020304;
    server.peer_psk_binder = @as([32]u8, @splat(0x42));
    server.peer_psk_binder_msg_offset = 7;
    server.peer_psk_binder_valid = true;
    server.psk_selected = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualStrings("old", server.peer_psk_identity[0..server.peer_psk_identity_len]);
    try std.testing.expectEqual(@as(u32, 0x01020304), server.peer_psk_obfuscated_ticket_age);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x42))), &server.peer_psk_binder);
    try std.testing.expectEqual(@as(usize, 7), server.peer_psk_binder_msg_offset);
    try std.testing.expect(server.peer_psk_binder_valid);
    try std.testing.expect(server.psk_selected);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects undersized ClientHello PSK binders vector" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(hello, @backingInt(ExtType.pre_shared_key));

    const identities_len = readU16(hello[psk_ext.body_offset..]);
    const binders_len_offset = psk_ext.body_offset + 2 + identities_len;
    writeU16(hello[binders_len_offset..][0..2], 32);

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects ClientHello without transport parameters without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const transport_parameters = try clientHelloExtension(hello, @backingInt(ExtType.quic_transport_parameters));
    writeU16(hello[transport_parameters.header_offset..][0..2], 0xaaaa);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.MissingExtension, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects trailing ClientHello PSK binder bytes" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const psk_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.pre_shared_key));

    const insert_offset = psk_ext.body_offset + psk_ext.body_len;
    std.mem.copyBackwards(u8, hello_buf[insert_offset + 1 .. base_hello.len + 1], hello_buf[insert_offset..base_hello.len]);
    hello_buf[insert_offset] = 0x00;
    writeU16(hello_buf[psk_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(psk_ext.body_len + 1)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + 1);
    const extensions_len = readU16(hello_buf[psk_ext.extensions_len_offset..]);
    writeU16(hello_buf[psk_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + 1)));
    const hello = hello_buf[0 .. base_hello.len + 1];

    var server = Tls13Handshake.initServerWithPsk(.{}, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects oversized ClientHello transport parameters without committing parsed state" {
    var hello_buf: [2048]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    var peer_tp: [1025]u8 = undefined;
    @memset(&peer_tp, 0xaa);
    const hello = try extendClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.quic_transport_parameters),
        &peer_tp,
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects invalid ClientHello legacy_version" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    writeU16(hello[4..][0..2], 0x0301);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.UnsupportedVersion, server.step());
}

test "Tls13Handshake server accepts non-empty ClientHello legacy_session_id" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const session_id_len_offset = 4 + 2 + 32;
    const insert_offset = session_id_len_offset + 1;
    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + 1 .. base_hello.len + 1],
        hello_buf[insert_offset..base_hello.len],
    );
    hello_buf[session_id_len_offset] = 1;
    hello_buf[insert_offset] = 0xaa;
    try setClientHelloBodyLen(&hello_buf, base_hello.len + 1 - 4);
    const hello = hello_buf[0 .. base_hello.len + 1];

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    // Non-empty legacy_session_id is accepted (RFC 8446 §4.1.2; QUIC clients
    // like quic-go send one). Server saves and echoes it in ServerHello.
    const action = try server.step();
    _ = action;
    try std.testing.expectEqual(@as(u8, 1), server.peer_session_id_len);
}

test "Tls13Handshake server rejects malformed ClientHello cipher_suites length" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const body = hello[4..];
    const session_id_len_offset = 2 + 32;
    const cipher_suites_len_offset = 4 + session_id_len_offset + 1 + body[session_id_len_offset];
    writeU16(hello[cipher_suites_len_offset..][0..2], 1);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server tolerates empty ClientHello compression_methods" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const body = hello[4..];
    const session_id_len_offset = 2 + 32;
    const cipher_suites_len_offset = 4 + session_id_len_offset + 1 + body[session_id_len_offset];
    const compression_methods_len_offset = cipher_suites_len_offset + 2 + readU16(hello[cipher_suites_len_offset..]);
    hello[compression_methods_len_offset] = 0;

    // Lenient parse: the compression_methods block is skipped, so an empty
    // block is not a DecodeError.
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    if (server.step()) |action| {
        _ = action;
    } else |err| {
        try std.testing.expect(err != error.DecodeError);
    }
}

test "Tls13Handshake server tolerates non-null ClientHello compression method" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const body = hello[4..];
    const session_id_len_offset = 2 + 32;
    const cipher_suites_len_offset = 4 + session_id_len_offset + 1 + body[session_id_len_offset];
    const compression_methods_len_offset = cipher_suites_len_offset + 2 + readU16(hello[cipher_suites_len_offset..]);
    hello[compression_methods_len_offset + 1] = 1;

    // Lenient parse: the compression_methods block is skipped, so a non-null
    // method is not a DecodeError.
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    if (server.step()) |action| {
        _ = action;
    } else |err| {
        try std.testing.expect(err != error.DecodeError);
    }
}

test "Tls13Handshake server rejects ClientHello supported_groups without X25519" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const groups = try clientHelloExtension(hello, @backingInt(ExtType.supported_groups));
    writeU16(hello[groups.body_offset + 2 ..][0..2], 0x0017);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.NoKeyShare, server.step());
}

fn clientHelloWithP384(buf: []u8, public_key: []const u8) ![]u8 {
    const base = try clientHelloBytes(.{}, buf);
    const groups = try replaceClientHelloExtensionBody(buf, base.len, @backingInt(ExtType.supported_groups), &.{
        0, 4, 0, 0x18, 0, 0x1d,
    });
    const empty = try replaceClientHelloExtensionBody(buf, groups.len, @backingInt(ExtType.key_share), &.{ 0, 0 });
    return appendClientHelloKeyShareEntry(buf, empty.len, group_secp384r1, public_key);
}

test "Tls13Handshake server accepts a P-384 share without an X25519 share" {
    const client = try EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(0x42));
    var buf: [1024]u8 = undefined;
    const hello = try clientHelloWithP384(&buf, &client.public_key.toUncompressedSec1());
    var server = Tls13Handshake.initServer(.{}, &.{});
    server.provideData(hello);
    try std.testing.expectEqual(Action._continue, try server.step());
    const response = (try server.step()).send_data.data;
    const share = try serverHelloExtension(response, @backingInt(ExtType.key_share));
    const body = response[share.body_offset..][0..share.body_len];
    try std.testing.expectEqual(group_secp384r1, readU16(body));
    try std.testing.expectEqual(97, readU16(body[2..]));
    const peer = try crypto.ecc.P384.fromSec1(body[4..]);
    const shared = try peer.mul(client.secret_key.bytes, .big);
    var expected = KeySchedule.init();
    expected.deriveHandshakeSecrets(&shared.affineCoordinates().x.toBytes(.big), server.transcript.current());
    try std.testing.expectEqualSlices(u8, &expected.handshake_secret, &server.key_schedule.handshake_secret);
}

test "Tls13Handshake server prefers X25519 even when P-384 comes first" {
    var buf: [1024]u8 = undefined;
    const base = try clientHelloWithP384(&buf, &crypto.ecc.P384.basePoint.toUncompressedSec1());
    const public = X25519.recoverPublicKey(@splat(0x42));
    const hello = try appendClientHelloKeyShareEntry(&buf, base.len, group_x25519, &public);
    var server = Tls13Handshake.initServer(.{}, &.{});
    server.provideData(hello);
    try std.testing.expectEqual(Action._continue, try server.step());
    const response = (try server.step()).send_data.data;
    const share = try serverHelloExtension(response, @backingInt(ExtType.key_share));
    try std.testing.expectEqual(group_x25519, readU16(response[share.body_offset..]));
}

test "Tls13Handshake server rejects a P-384 share missing from supported_groups" {
    var buf: [1024]u8 = undefined;
    const base = try clientHelloWithP384(&buf, &crypto.ecc.P384.basePoint.toUncompressedSec1());
    const hello = try replaceClientHelloExtensionBody(&buf, base.len, @backingInt(ExtType.supported_groups), &.{ 0, 2, 0, 0x1d });
    var server = Tls13Handshake.initServer(.{}, &.{});
    server.provideData(hello);
    try std.testing.expectError(error.NoKeyShare, server.step());
    try std.testing.expect(!server.peer_tp_available);
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects malformed P-384 shares before committing ClientHello" {
    var invalid: [97]u8 = @splat(0);
    invalid[0] = 4;
    const compressed = crypto.ecc.P384.basePoint.toCompressedSec1();
    for ([_][]const u8{ &invalid, invalid[0..96], &compressed }) |key| {
        var buf: [1024]u8 = undefined;
        var server = Tls13Handshake.initServer(.{}, &.{});
        const before = server.transcript.current();
        server.provideData(try clientHelloWithP384(&buf, key));
        try std.testing.expectError(error.DecodeError, server.step());
        try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
        try std.testing.expectEqualSlices(u8, &before, &server.transcript.current());
        try std.testing.expect(!server.peer_tp_available);
        try std.testing.expect(!server.key_schedule.handshake_secret_derived);
    }
}

test "Tls13Handshake server rejects invalid ClientHello X25519 public key" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const share = try clientHelloExtension(hello, @backingInt(ExtType.key_share));
    if (share.body_len < 2 + 2 + 2 + 32) return error.TestUnexpectedResult;
    @memset(hello[share.body_offset + 6 ..][0..32], 0);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    const transcript_before = server.transcript.current();
    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expect(!server.key_schedule.handshake_secret_derived);
    try std.testing.expect(!server.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.server_send_server_hello, server.state);
}

test "Tls13Handshake server records generated ServerHello random after successful build" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);

    const server_hello_action = try server.step();
    try std.testing.expect(std.meta.activeTag(server_hello_action) == .send_data);
    const server_hello = server_hello_action.send_data.data;
    try std.testing.expect(server.server_random_available);
    try std.testing.expectEqualSlices(u8, server_hello[6..38], &server.server_random);
}

test "Tls13Handshake server rejects invalid ClientHello X25519 public key without committing server random" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const share = try clientHelloExtension(hello, @backingInt(ExtType.key_share));
    if (share.body_len < 2 + 2 + 2 + 32) return error.TestUnexpectedResult;
    @memset(hello[share.body_offset + 6 ..][0..32], 0);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const old_server_random = @as([32]u8, @splat(0x42));
    server.server_random = old_server_random;
    server.server_random_available = true;
    server.out_len = 7;
    @memset(server.out_buf[0..7], 0xa5);
    server.provideData(hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    const transcript_before = server.transcript.current();

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &old_server_random, &server.server_random);
    try std.testing.expect(server.server_random_available);
    try std.testing.expectEqual(@as(usize, 7), server.out_len);
    try std.testing.expectEqualSlices(u8, &(@as([7]u8, @splat(0xa5))), server.out_buf[0..7]);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expect(!server.key_schedule.handshake_secret_derived);
    try std.testing.expect(!server.pending_install_handshake);
    try std.testing.expectEqual(HandshakeState.server_send_server_hello, server.state);
}

test "Tls13Handshake server rejects duplicate ClientHello supported_groups entries" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const groups = try clientHelloExtension(base_hello, @backingInt(ExtType.supported_groups));
    const insert_offset = groups.body_offset + groups.body_len;

    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + 2 .. base_hello.len + 2],
        hello_buf[insert_offset..base_hello.len],
    );
    writeU16(hello_buf[insert_offset..][0..2], group_x25519);
    const groups_len = readU16(hello_buf[groups.body_offset..]);
    writeU16(hello_buf[groups.body_offset..][0..2], groups_len + 2);
    writeU16(hello_buf[groups.header_offset + 2 ..][0..2], @as(u16, @intCast(groups.body_len + 2)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + 2);
    const extensions_len = readU16(hello_buf[groups.extensions_len_offset..]);
    writeU16(hello_buf[groups.extensions_len_offset..][0..2], extensions_len + 2);
    const hello = hello_buf[0 .. base_hello.len + 2];

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects missing ClientHello supported_groups without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const groups = try clientHelloExtension(hello, @backingInt(ExtType.supported_groups));
    writeU16(hello[groups.header_offset..][0..2], 0xaaaa);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.MissingExtension, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects missing signature_algorithms without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const sig_algs = try clientHelloExtension(hello, @backingInt(ExtType.signature_algorithms));
    writeU16(hello[sig_algs.header_offset..][0..2], 0xaaaa);

    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&cert_der},
    }, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.MissingExtension, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects duplicate ClientHello signature_algorithms entries without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try replaceClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.signature_algorithms),
        &[_]u8{
            0x00, 0x08,
            0x04, 0x03,
            0x08, 0x07,
            0x08, 0x04,
            0x04, 0x03,
        },
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects missing certificate private key without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&cert_der},
    }, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();

    server.provideData(hello);
    try std.testing.expectError(error.BadCertificate, server.step());
    try std.testing.expectEqual(@as(usize, 0), server.out_len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects invalid certificate private key without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    const short_private_key = [_]u8{0xaa};
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&cert_der},
        .private_key_bytes = &short_private_key,
    }, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();

    server.provideData(hello);
    try std.testing.expectError(error.BadCertificate, server.step());
    try std.testing.expectEqual(@as(usize, 0), server.out_len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects CertificateVerify invalid private key without committing output state" {
    const short_private_key = [_]u8{0xaa};
    var server = Tls13Handshake.initServer(.{
        .private_key_bytes = &short_private_key,
        .private_key_algorithm = .ed25519,
    }, &[_]u8{});
    server.state = .server_send_certificate_verify;
    server.out_len = 9;
    @memset(server.out_buf[0..9], 0x5a);
    const transcript_before = server.transcript.current();

    try std.testing.expectError(error.BadCertificate, server.serverBuildCertificateVerify());
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(@as(usize, 9), server.out_len);
    try std.testing.expectEqualSlices(u8, &(@as([9]u8, @splat(0x5a))), server.out_buf[0..9]);
    try std.testing.expectEqual(HandshakeState.server_send_certificate_verify, server.state);
}

test "Tls13Handshake server rejects invalid certificate chain without committing output state" {
    const leaf = [_]u8{ 0x30, 0x03, 0x01 };
    const empty_issuer = [_]u8{};
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{ &leaf, &empty_issuer },
    }, &[_]u8{});
    server.state = .server_send_certificate;
    server.out_len = 9;
    @memset(server.out_buf[0..9], 0x5a);
    const transcript_before = server.transcript.current();

    try std.testing.expectError(error.BadCertificate, server.serverBuildCertificate());
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(@as(usize, 9), server.out_len);
    try std.testing.expectEqualSlices(u8, &(@as([9]u8, @splat(0x5a))), server.out_buf[0..9]);
    try std.testing.expectEqual(HandshakeState.server_send_certificate, server.state);
}

test "Tls13Handshake server rejects empty certificate entry without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const empty_cert = [_]u8{};
    const private_key = @as([32]u8, @splat(0x55));
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&empty_cert},
        .private_key_bytes = &private_key,
        .private_key_algorithm = .ed25519,
    }, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();

    server.provideData(hello);
    try std.testing.expectError(error.BadCertificate, server.step());
    try std.testing.expectEqual(@as(usize, 0), server.out_len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects oversized certificate flight without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const oversized_cert = @as([16372]u8, @splat(0xaa));
    const private_key = @as([32]u8, @splat(0x55));
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&oversized_cert},
        .private_key_bytes = &private_key,
        .private_key_algorithm = .ed25519,
    }, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const old_peer_key_share = @as([32]u8, @splat(0x24));
    server.peer_x25519_public = old_peer_key_share;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();

    server.provideData(hello);
    try std.testing.expectError(error.BadCertificate, server.step());
    try std.testing.expectEqual(@as(usize, 0), server.out_len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &old_peer_key_share, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server accepts selected PSK without ClientHello signature_algorithms" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const sig_algs = try clientHelloExtension(hello, @backingInt(ExtType.signature_algorithms));
    writeU16(hello[sig_algs.header_offset..][0..2], 0xaaaa);
    try refreshClientHelloPskBinder(hello, psk);

    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    var server = Tls13Handshake.initServerWithPsk(.{
        .cert_chain_der = &.{&cert_der},
    }, &[_]u8{}, psk);
    server.provideData(hello);
    try std.testing.expectEqual(std.meta.Tag(Action)._continue, std.meta.activeTag(try server.step()));
    try std.testing.expect(server.psk_selected);
    try std.testing.expect(server.peer_psk_binder_valid);
}

test "Tls13Handshake server rejects PSK fallback without ClientHello signature_algorithms" {
    const psk = @as([secret_len]u8, @splat(0xab));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloPskBytes(.{}, psk, &hello_buf);
    const sig_algs = try clientHelloExtension(hello, @backingInt(ExtType.signature_algorithms));
    writeU16(hello[sig_algs.header_offset..][0..2], 0xaaaa);
    try refreshClientHelloPskBinder(hello, psk);

    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    const other_ticket = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    var server = Tls13Handshake.initServerWithPsk(.{
        .cert_chain_der = &.{&cert_der},
    }, &[_]u8{}, psk);
    try server.setServerPskIdentity(&other_ticket);
    server.provideData(hello);
    try std.testing.expectError(error.MissingExtension, server.step());
    try std.testing.expect(!server.psk_selected);
    try std.testing.expect(!server.peer_psk_binder_valid);
}

test "Tls13Handshake server rejects unsupported CertificateVerify signature scheme" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const sig_algs = try clientHelloExtension(hello, @backingInt(ExtType.signature_algorithms));
    writeU16(hello[sig_algs.body_offset + 2 ..][0..2], 0x0805);
    writeU16(hello[sig_algs.body_offset + 4 ..][0..2], 0x0806);
    writeU16(hello[sig_algs.body_offset + 6 ..][0..2], sig_rsa_pss_rsae_sha256);
    writeU16(hello[sig_algs.body_offset + 8 ..][0..2], 0x0808);

    const cert_der = [_]u8{ 0x30, 0x03, 0x01 };
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &.{&cert_der},
        .private_key_algorithm = .ecdsa_p256_sha256,
    }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, server.step());
}

test "Tls13Handshake server rejects malformed ClientHello supported_versions length" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const versions = try clientHelloExtension(hello, @backingInt(ExtType.supported_versions));
    hello[versions.body_offset] = 3;

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects duplicate ClientHello supported_versions entries without committing parsed state" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try replaceClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.supported_versions),
        &[_]u8{
            0x04,
            0x03,
            0x04,
            0x03,
            0x04,
        },
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    server.client_random_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expect(server.client_random_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects malformed ClientHello key_share length" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{}, &hello_buf);
    const key_share = try clientHelloExtension(hello, @backingInt(ExtType.key_share));
    writeU16(hello[key_share.body_offset..][0..2], @as(u16, @intCast(key_share.body_len - 3)));

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects empty ClientHello key_share vector as no key share" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try replaceClientHelloExtensionBody(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.key_share),
        &[_]u8{ 0x00, 0x00 },
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    const old_peer_key = @as([32]u8, @splat(0x46));
    server.peer_x25519_public = old_peer_key;
    server.provideData(hello);
    try std.testing.expectError(error.NoKeyShare, server.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &server.peer_x25519_public);
    try std.testing.expect(!server.key_schedule.handshake_secret_derived);
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects duplicate ClientHello X25519 key_share entries" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const key_share = try clientHelloExtension(base_hello, @backingInt(ExtType.key_share));
    const share_entry_len = key_share.body_len - 2;
    const insert_offset = key_share.body_offset + key_share.body_len;
    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + share_entry_len .. base_hello.len + share_entry_len],
        hello_buf[insert_offset..base_hello.len],
    );
    @memcpy(hello_buf[insert_offset..][0..share_entry_len], hello_buf[key_share.body_offset + 2 ..][0..share_entry_len]);

    const shares_len = readU16(hello_buf[key_share.body_offset..]);
    writeU16(hello_buf[key_share.body_offset..][0..2], @as(u16, @intCast(shares_len + share_entry_len)));
    writeU16(hello_buf[key_share.header_offset + 2 ..][0..2], @as(u16, @intCast(key_share.body_len + share_entry_len)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + share_entry_len);
    const extensions_len = readU16(hello_buf[key_share.extensions_len_offset..]);
    writeU16(hello_buf[key_share.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + share_entry_len)));
    const hello = hello_buf[0 .. base_hello.len + share_entry_len];

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects duplicate unsupported ClientHello key_share groups" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const with_first = try appendClientHelloKeyShareEntry(&hello_buf, base_hello.len, 0x0017, &[_]u8{0x01});
    const hello = try appendClientHelloKeyShareEntry(&hello_buf, with_first.len, 0x0017, &[_]u8{0x02});

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects ClientHello key_share groups absent from supported_groups" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendClientHelloKeyShareEntry(&hello_buf, base_hello.len, 0x0017, &[_]u8{0x01});

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects ClientHello key_share order that differs from supported_groups" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const with_extra_share = try appendClientHelloKeyShareEntry(&hello_buf, base_hello.len, 0x0017, &[_]u8{0x01});
    const groups = try clientHelloExtension(with_extra_share, @backingInt(ExtType.supported_groups));
    const insert_offset = groups.body_offset + 2;

    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + 2 .. with_extra_share.len + 2],
        hello_buf[insert_offset..with_extra_share.len],
    );
    writeU16(hello_buf[insert_offset..][0..2], 0x0017);
    const groups_len = readU16(hello_buf[groups.body_offset..]);
    writeU16(hello_buf[groups.body_offset..][0..2], groups_len + 2);
    writeU16(hello_buf[groups.header_offset + 2 ..][0..2], @as(u16, @intCast(groups.body_len + 2)));
    try setClientHelloBodyLen(&hello_buf, with_extra_share.len - 4 + 2);
    const extensions_len = readU16(hello_buf[groups.extensions_len_offset..]);
    writeU16(hello_buf[groups.extensions_len_offset..][0..2], extensions_len + 2);
    const hello = hello_buf[0 .. with_extra_share.len + 2];

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects later ClientHello error without committing peer key share" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendDuplicateClientHelloExtension(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.supported_versions),
    );

    const old_peer_key = @as([32]u8, @splat(0x42));
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_x25519_public = old_peer_key;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &old_peer_key, &server.peer_x25519_public);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects empty ClientHello key_share entry" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const key_share = try clientHelloExtension(base_hello, @backingInt(ExtType.key_share));
    const empty_unknown_share = [_]u8{
        0x00, 0x17, // secp256r1, unsupported here
        0x00, 0x00, // empty key_exchange is invalid for any group
    };
    const insert_offset = key_share.body_offset + key_share.body_len;
    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + empty_unknown_share.len .. base_hello.len + empty_unknown_share.len],
        hello_buf[insert_offset..base_hello.len],
    );
    @memcpy(hello_buf[insert_offset..][0..empty_unknown_share.len], &empty_unknown_share);

    const shares_len = readU16(hello_buf[key_share.body_offset..]);
    writeU16(hello_buf[key_share.body_offset..][0..2], @as(u16, @intCast(shares_len + empty_unknown_share.len)));
    writeU16(hello_buf[key_share.header_offset + 2 ..][0..2], @as(u16, @intCast(key_share.body_len + empty_unknown_share.len)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + empty_unknown_share.len);
    const extensions_len = readU16(hello_buf[key_share.extensions_len_offset..]);
    writeU16(hello_buf[key_share.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + empty_unknown_share.len)));
    const hello = hello_buf[0 .. base_hello.len + empty_unknown_share.len];

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects malformed ClientHello ALPN length" {
    const alpn = [_][]const u8{"hq-interop"};
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{ .alpn = &alpn }, &hello_buf);
    const alpn_ext = try clientHelloExtension(hello, @backingInt(ExtType.alpn));
    writeU16(hello[alpn_ext.body_offset..][0..2], @as(u16, @intCast(alpn_ext.body_len - 1)));

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects empty ClientHello ALPN protocol without committing selection" {
    const alpn = [_][]const u8{"hq-interop"};
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{ .alpn = &alpn }, &hello_buf);
    const alpn_ext = try clientHelloExtension(hello, @backingInt(ExtType.alpn));
    try std.testing.expect(alpn_ext.body_len >= 3);
    hello_buf[alpn_ext.body_offset + 2] = 0;

    var server = Tls13Handshake.initServer(.{ .alpn = &alpn }, &[_]u8{});
    @memcpy(server.negotiated_alpn[0..3], "old");
    server.negotiated_alpn_len = 3;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualStrings("old", server.negotiated_alpn[0..server.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects duplicate ClientHello ALPN protocols" {
    const protocol = "hq-interop";
    const alpn = [_][]const u8{protocol};
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{ .alpn = &alpn }, &hello_buf);
    const alpn_ext = try clientHelloExtension(base_hello, @backingInt(ExtType.alpn));
    const duplicate_len = 1 + protocol.len;
    const insert_offset = alpn_ext.body_offset + alpn_ext.body_len;

    std.mem.copyBackwards(
        u8,
        hello_buf[insert_offset + duplicate_len .. base_hello.len + duplicate_len],
        hello_buf[insert_offset..base_hello.len],
    );
    hello_buf[insert_offset] = @intCast(protocol.len);
    @memcpy(hello_buf[insert_offset + 1 ..][0..protocol.len], protocol);
    const list_len = readU16(hello_buf[alpn_ext.body_offset..]);
    writeU16(hello_buf[alpn_ext.body_offset..][0..2], @as(u16, @intCast(list_len + duplicate_len)));
    writeU16(hello_buf[alpn_ext.header_offset + 2 ..][0..2], @as(u16, @intCast(alpn_ext.body_len + duplicate_len)));
    try setClientHelloBodyLen(&hello_buf, base_hello.len - 4 + duplicate_len);
    const extensions_len = readU16(hello_buf[alpn_ext.extensions_len_offset..]);
    writeU16(hello_buf[alpn_ext.extensions_len_offset..][0..2], @as(u16, @intCast(extensions_len + duplicate_len)));
    const hello = hello_buf[0 .. base_hello.len + duplicate_len];

    var server = Tls13Handshake.initServer(.{ .alpn = &alpn }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects later ClientHello error without committing ALPN" {
    const alpn = [_][]const u8{"hq-interop"};
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{ .alpn = &alpn }, &hello_buf);
    const hello = try appendDuplicateClientHelloExtension(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.supported_versions),
    );

    var server = Tls13Handshake.initServer(.{ .alpn = &alpn }, &[_]u8{});
    @memcpy(server.negotiated_alpn[0..3], "old");
    server.negotiated_alpn_len = 3;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualStrings("old", server.negotiated_alpn[0..server.negotiated_alpn_len]);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects later ClientHello error without committing peer transport parameters" {
    var hello_buf: [1024]u8 = undefined;
    const base_hello = try clientHelloBytes(.{}, &hello_buf);
    const hello = try appendDuplicateClientHelloExtension(
        &hello_buf,
        base_hello.len,
        @backingInt(ExtType.supported_versions),
    );

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.peer_tp[0] = 0xde;
    server.peer_tp[1] = 0xad;
    server.peer_tp_len = 2;
    server.peer_tp_available = true;
    const transcript_before = server.transcript.current();
    server.provideData(hello);

    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad }, server.peer_tp[0..server.peer_tp_len]);
    try std.testing.expect(server.peer_tp_available);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects empty local ALPN protocol name" {
    const client_alpn = [_][]const u8{"hq-interop"};
    const server_alpn = [_][]const u8{""};
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{ .alpn = &client_alpn }, &hello_buf);

    var server = Tls13Handshake.initServer(.{ .alpn = &server_alpn }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects oversized local ALPN protocol name" {
    const client_alpn = [_][]const u8{"hq-interop"};
    const server_alpn = [_][]const u8{&@as([256]u8, @splat('a'))};
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{ .alpn = &client_alpn }, &hello_buf);

    var server = Tls13Handshake.initServer(.{ .alpn = &server_alpn }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects duplicate local ALPN protocol names" {
    const client_alpn = [_][]const u8{"hq-interop"};
    const server_alpn = [_][]const u8{ "hq-interop", "hq-interop" };
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{ .alpn = &client_alpn }, &hello_buf);

    var server = Tls13Handshake.initServer(.{ .alpn = &server_alpn }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects empty local SNI" {
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{
        .server_name = "example.com",
    }, &hello_buf);

    var server = Tls13Handshake.initServer(.{
        .server_name = "",
    }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects oversized local SNI" {
    const long_name = &@as([257]u8, @splat('a'));
    var hello_buf: [1024]u8 = undefined;
    const hello = try clientHelloBytes(.{
        .server_name = "example.com",
    }, &hello_buf);

    var server = Tls13Handshake.initServer(.{
        .server_name = long_name,
    }, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server accepts matching ClientHello SNI" {
    var client = Tls13Handshake.initClient(.{
        .server_name = "Example.COM",
    }, &[_]u8{});
    var server = Tls13Handshake.initServer(.{
        .server_name = "example.com",
    }, &[_]u8{});

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);

    server.provideData(client_hello_action.send_data.data);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expectEqualStrings("Example.COM", server.client_sni[0..server.client_sni_len]);
}

test "Tls13Handshake server records ClientHello random after successful parse" {
    var client = Tls13Handshake.initClient(.{
        .server_name = "example.com",
    }, &[_]u8{});
    var server = Tls13Handshake.initServer(.{
        .server_name = "example.com",
    }, &[_]u8{});

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);
    const client_hello = client_hello_action.send_data.data;

    server.provideData(client_hello);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expectEqualSlices(u8, client_hello[6..38], &server.client_random);
    try std.testing.expect(server.client_random_available);
}

test "Tls13Handshake server rejects oversized ClientHello SNI host_name" {
    const long_name = &@as([257]u8, @splat('a'));
    var client = Tls13Handshake.initClient(.{
        .server_name = long_name,
    }, &[_]u8{});
    var server = Tls13Handshake.initServer(.{}, &[_]u8{});

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);

    server.provideData(client_hello_action.send_data.data);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects duplicate ClientHello SNI name types" {
    var hello_buf: [2048]u8 = undefined;
    const base_hello = try clientHelloBytes(.{
        .server_name = "example.com",
    }, &hello_buf);
    const with_unknown_name = try appendClientHelloServerNameEntry(&hello_buf, base_hello.len, 1, "one");
    const hello = try appendClientHelloServerNameEntry(&hello_buf, with_unknown_name.len, 1, "two");

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects malformed ClientHello SNI list length" {
    var hello_buf: [2048]u8 = undefined;
    const hello = try clientHelloBytes(.{
        .server_name = "example.com",
    }, &hello_buf);
    const ext = try clientHelloExtension(hello, @backingInt(ExtType.server_name));
    try std.testing.expect(ext.body_len >= 2);
    writeU16(hello_buf[ext.body_offset..][0..2], @as(u16, @intCast(ext.body_len - 1)));

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "Tls13Handshake server rejects empty ClientHello SNI host_name without committing parsed name" {
    var hello_buf: [2048]u8 = undefined;
    const hello = try clientHelloBytes(.{
        .server_name = "example.com",
    }, &hello_buf);
    const ext = try clientHelloExtension(hello, @backingInt(ExtType.server_name));
    try std.testing.expect(ext.body_len >= 5);
    try std.testing.expectEqual(@as(u8, 0), hello_buf[ext.body_offset + 2]);
    writeU16(hello_buf[ext.body_offset + 3 ..][0..2], 0);

    var server = Tls13Handshake.initServer(.{}, &[_]u8{});
    @memcpy(server.client_sni[0..3], "old");
    server.client_sni_len = 3;
    const old_client_random = @as([32]u8, @splat(0x42));
    server.client_random = old_client_random;
    const transcript_before = server.transcript.current();

    server.provideData(hello);
    try std.testing.expectError(error.DecodeError, server.step());
    try std.testing.expectEqualStrings("old", server.client_sni[0..server.client_sni_len]);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake server rejects missing ClientHello SNI when configured" {
    var client = Tls13Handshake.initClient(.{}, &[_]u8{});
    var server = Tls13Handshake.initServer(.{
        .server_name = "example.com",
    }, &[_]u8{});

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);

    server.provideData(client_hello_action.send_data.data);
    try std.testing.expectError(error.UnrecognizedName, server.step());
}

test "Tls13Handshake server rejects mismatched ClientHello SNI when configured" {
    var client = Tls13Handshake.initClient(.{
        .server_name = "other.example",
    }, &[_]u8{});
    var server = Tls13Handshake.initServer(.{
        .server_name = "example.com",
    }, &[_]u8{});

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);

    server.provideData(client_hello_action.send_data.data);
    try std.testing.expectError(error.UnrecognizedName, server.step());
}

test "Tls13Handshake server rejects mismatched ClientHello SNI without committing parsed name" {
    var client = Tls13Handshake.initClient(.{
        .server_name = "other.example",
    }, &[_]u8{});
    var server = Tls13Handshake.initServer(.{
        .server_name = "example.com",
    }, &[_]u8{});
    @memcpy(server.client_sni[0..3], "old");
    server.client_sni_len = 3;
    const old_client_random = @as([32]u8, @splat(0x24));
    server.client_random = old_client_random;
    const transcript_before = server.transcript.current();

    const client_hello_action = try client.step();
    try std.testing.expect(std.meta.activeTag(client_hello_action) == .send_data);

    server.provideData(client_hello_action.send_data.data);
    try std.testing.expectError(error.UnrecognizedName, server.step());
    try std.testing.expectEqualStrings("old", server.client_sni[0..server.client_sni_len]);
    try std.testing.expectEqualSlices(u8, &old_client_random, &server.client_random);
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_hello, server.state);
}

test "Tls13Handshake client↔server loopback completes with matching secrets" {
    // Server ECDSA P-256 key pair (real private key for CertificateVerify).
    const seed = @as([32]u8, @splat(0x55));
    const server_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(seed);
    const server_priv = server_kp.secret_key.bytes; // 32-byte P-256 scalar

    const alpn = [_][]const u8{"hq-interop"};
    const client_tp = [_]u8{ 0x01, 0x02, 0x03 };
    const server_tp = [_]u8{ 0xAA, 0xBB };
    const cert_der = [_]u8{ 0x30, 0x82, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF };

    var client = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
        .skip_cert_verify = true, // leaf cert is a dummy DER
    }, &client_tp);
    var server = Tls13Handshake.initServer(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&cert_der},
        .private_key_bytes = &server_priv,
        .private_key_algorithm = .ecdsa_p256_sha256,
    }, &server_tp);

    // 1. Client emits ClientHello.
    const ch_action = try client.step();
    try std.testing.expect(std.meta.activeTag(ch_action) == .send_data);
    try std.testing.expectEqual(EncryptionLevel.initial, ch_action.send_data.level);
    const client_hello = ch_action.send_data.data;

    // 2. Server consumes ClientHello; collect ServerHello (initial) +
    //    EE/Certificate/CertificateVerify/Finished (handshake).
    server.provideData(client_hello);
    var srv_initial: [512]u8 = undefined;
    var srv_initial_len: usize = 0;
    var srv_hs: [4096]u8 = undefined;
    var srv_hs_len: usize = 0;
    var srv_hs_keys = false;
    var srv_app_keys = false;
    while (true) {
        const a = try server.step();
        switch (a) {
            .send_data => |sd| {
                if (sd.level == .initial) {
                    @memcpy(srv_initial[srv_initial_len..][0..sd.data.len], sd.data);
                    srv_initial_len += sd.data.len;
                } else {
                    @memcpy(srv_hs[srv_hs_len..][0..sd.data.len], sd.data);
                    srv_hs_len += sd.data.len;
                }
            },
            .install_keys => |ik| {
                if (ik.level == .handshake) srv_hs_keys = true;
                if (ik.level == .application) srv_app_keys = true;
            },
            .wait_for_data, .complete => break,
            ._continue => continue,
        }
    }
    try std.testing.expect(srv_initial_len > 0); // ServerHello
    try std.testing.expect(srv_hs_len > 0); // EE+Cert+CV+Finished
    try std.testing.expect(srv_hs_keys);
    try std.testing.expect(srv_app_keys);

    // 3. Client consumes ServerHello + handshake flight; emits client Finished.
    client.provideData(srv_initial[0..srv_initial_len]);
    client.provideData(srv_hs[0..srv_hs_len]);
    var cli_fin: [256]u8 = undefined;
    var cli_fin_len: usize = 0;
    var cli_hs_keys = false;
    var cli_app_keys = false;
    while (true) {
        const a = try client.step();
        switch (a) {
            .send_data => |sd| {
                @memcpy(cli_fin[cli_fin_len..][0..sd.data.len], sd.data);
                cli_fin_len += sd.data.len;
            },
            .install_keys => |ik| {
                if (ik.level == .handshake) cli_hs_keys = true;
                if (ik.level == .application) cli_app_keys = true;
            },
            .wait_for_data, .complete => break,
            ._continue => continue,
        }
    }
    try std.testing.expect(cli_hs_keys);
    try std.testing.expect(cli_app_keys);
    try std.testing.expectEqual(@as(usize, 36), cli_fin_len); // client Finished

    // 4. Server consumes client Finished → connected.
    server.provideData(cli_fin[0..cli_fin_len]);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(server.isComplete());

    // 5. Both complete; traffic secrets match (shared schedule).
    try std.testing.expect(client.isComplete());
    try std.testing.expectEqualSlices(u8, &client.key_schedule.client_handshake_traffic_secret, &server.key_schedule.client_handshake_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.server_handshake_traffic_secret, &server.key_schedule.server_handshake_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.client_app_traffic_secret, &server.key_schedule.client_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.server_app_traffic_secret, &server.key_schedule.server_app_traffic_secret);

    // 6. ALPN negotiated on both sides.
    try std.testing.expectEqualStrings("hq-interop", client.negotiated_alpn[0..client.negotiated_alpn_len]);
    try std.testing.expectEqualStrings("hq-interop", server.negotiated_alpn[0..server.negotiated_alpn_len]);

    // 7. Peer transport parameters crossed over.
    try std.testing.expectEqualSlices(u8, &server_tp, client.peer_tp[0..client.peer_tp_len]);
    try std.testing.expectEqualSlices(u8, &client_tp, server.peer_tp[0..server.peer_tp_len]);
}

test "Tls13Handshake mutual TLS loopback validates and proves client certificate ownership" {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const server_pem = @embedFile("../quic/testdata/quicz-echo-ca.pem");
    const client_ca_pem = @embedFile("../quic/testdata/quicz-client-ca.pem");
    const client_pem = @embedFile("../quic/testdata/quicz-client-auth.pem");
    const decodePem = struct {
        fn certificate(pem: []const u8, storage: []u8) ![]const u8 {
            const begin = std.mem.indexOf(u8, pem, begin_marker) orelse return error.TestUnexpectedResult;
            const encoded_start = begin + begin_marker.len;
            const encoded_end = std.mem.indexOfPos(u8, pem, encoded_start, end_marker) orelse return error.TestUnexpectedResult;
            const encoded = std.mem.trim(u8, pem[encoded_start..encoded_end], " \t\r\n");
            const der_len = try std.base64.standard.decoderWithIgnore("\r\n").decode(storage, encoded);
            return storage[0..der_len];
        }
    }.certificate;
    var server_cert_der_storage: [512]u8 = undefined;
    const server_cert_der = try decodePem(server_pem, &server_cert_der_storage);
    var client_ca_der_storage: [512]u8 = undefined;
    const client_ca_der = try decodePem(client_ca_pem, &client_ca_der_storage);
    var client_cert_der_storage: [512]u8 = undefined;
    const client_cert_der = try decodePem(client_pem, &client_cert_der_storage);

    const now_sec: i64 = 1_800_000_000;
    var server_trust_bundle = Certificate.Bundle.empty;
    defer server_trust_bundle.deinit(std.testing.allocator);
    try server_trust_bundle.bytes.appendSlice(std.testing.allocator, server_cert_der);
    try server_trust_bundle.parseCert(std.testing.allocator, 0, now_sec);
    var client_trust_bundle = Certificate.Bundle.empty;
    defer client_trust_bundle.deinit(std.testing.allocator);
    try client_trust_bundle.bytes.appendSlice(std.testing.allocator, client_ca_der);
    try client_trust_bundle.parseCert(std.testing.allocator, 0, now_sec);

    const private_key = [_]u8{
        0x5b, 0xbf, 0x4f, 0x5a, 0x48, 0x42, 0x9f, 0x00,
        0x5a, 0x57, 0x09, 0xc3, 0xb4, 0xc1, 0x3a, 0x64,
        0x2e, 0xb1, 0x61, 0xf5, 0x0b, 0xde, 0x64, 0x4b,
        0x3a, 0x38, 0xa6, 0x8f, 0xfa, 0x48, 0xda, 0x51,
    };
    const client_private_key = [_]u8{
        0xe8, 0x95, 0xe4, 0x62, 0x53, 0x3f, 0x09, 0x00,
        0x6c, 0x15, 0x69, 0x10, 0x7c, 0xad, 0x36, 0xc9,
        0x8d, 0x69, 0xc0, 0xfe, 0x84, 0xc8, 0x0f, 0xd2,
        0x93, 0xc3, 0xb0, 0xff, 0x7b, 0xc0, 0x2b, 0x32,
    };
    const alpn = [_][]const u8{"hq-interop"};
    const client_tp = [_]u8{ 0x01, 0x02, 0x03 };
    const server_tp = [_]u8{ 0xaa, 0xbb };
    var client = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "localhost",
        .now_sec = now_sec,
        .ca_bundle = &server_trust_bundle,
        .client_cert_chain_der = &.{ client_cert_der, client_ca_der },
        .client_private_key_bytes = &client_private_key,
    }, &client_tp);
    var server = Tls13Handshake.initServer(.{
        .alpn = &alpn,
        .cert_chain_der = &.{server_cert_der},
        .private_key_bytes = &private_key,
        .require_client_auth = true,
        .client_ca_bundle = &client_trust_bundle,
        .now_sec = now_sec,
    }, &server_tp);

    const client_hello = (try client.step()).send_data.data;
    server.provideData(client_hello);

    var server_initial: [512]u8 = undefined;
    var server_initial_len: usize = 0;
    var server_handshake: [4096]u8 = undefined;
    var server_handshake_len: usize = 0;
    while (true) {
        const action = try server.step();
        switch (action) {
            .send_data => |send_data| {
                const target, const target_len = if (send_data.level == .initial)
                    .{ &server_initial, &server_initial_len }
                else
                    .{ &server_handshake, &server_handshake_len };
                @memcpy(target[target_len.*..][0..send_data.data.len], send_data.data);
                target_len.* += send_data.data.len;
            },
            .install_keys, ._continue => continue,
            .wait_for_data, .complete => break,
        }
    }
    try std.testing.expect(server_initial_len > 0);
    try std.testing.expect(server_handshake_len > 0);

    client.provideData(server_initial[0..server_initial_len]);
    client.provideData(server_handshake[0..server_handshake_len]);
    var client_handshake: [4096]u8 = undefined;
    var client_handshake_len: usize = 0;
    while (true) {
        const action = try client.step();
        switch (action) {
            .send_data => |send_data| {
                @memcpy(client_handshake[client_handshake_len..][0..send_data.data.len], send_data.data);
                client_handshake_len += send_data.data.len;
            },
            .install_keys, ._continue => continue,
            .wait_for_data, .complete => break,
        }
    }
    try std.testing.expect(client.client_auth_requested);
    try std.testing.expect(client_handshake_len > 36); // Certificate + CertificateVerify + Finished

    server.provideData(client_handshake[0..client_handshake_len]);
    while (true) {
        const action = try server.step();
        switch (action) {
            ._continue, .install_keys => continue,
            .wait_for_data, .complete => break,
            .send_data => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(client.isComplete());
    try std.testing.expect(server.isComplete());
    try std.testing.expectEqualSlices(u8, &client.key_schedule.client_app_traffic_secret, &server.key_schedule.client_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.server_app_traffic_secret, &server.key_schedule.server_app_traffic_secret);
}

test "Tls13Handshake CertificateRequest includes configured client CA subjects" {
    var client_ca_bundle = Certificate.Bundle.empty;
    defer client_ca_bundle.deinit(std.testing.allocator);
    const subjects = [_][]const u8{
        &.{ 0x30, 0x03, 0x31, 0x01, 0x00 },
        &.{ 0x30, 0x03, 0x31, 0x01, 0x01 },
    };
    var server = Tls13Handshake.initServer(.{
        .require_client_auth = true,
        .client_ca_bundle = &client_ca_bundle,
        .client_ca_subjects = &subjects,
        .now_sec = 1_800_000_000,
    }, &.{});
    server.state = .server_send_certificate_request;
    const request = switch (try server.step()) {
        .send_data => |send_data| send_data.data,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(@as(u8, @backingInt(HandshakeType.certificate_request)), request[0]);
    try std.testing.expectEqual(@as(u8, 0), request[4]);
    const extensions_end = 7 + readU16(request[5..]);
    try std.testing.expectEqual(request.len, extensions_end);

    var pos: usize = 7;
    var found_authorities = false;
    var found_rsa_pss = false;
    while (pos < extensions_end) {
        const extension_type = readU16(request[pos..]);
        const extension_len = readU16(request[pos + 2 ..]);
        pos += 4;
        const extension = request[pos .. pos + extension_len];
        pos += extension_len;
        if (extension_type == @backingInt(ExtType.signature_algorithms)) {
            const signature_algorithms_len = readU16(extension[0..]);
            var signature_algorithm_pos: usize = 2;
            while (signature_algorithm_pos < signature_algorithms_len + 2) : (signature_algorithm_pos += 2) {
                if (readU16(extension[signature_algorithm_pos..]) == sig_rsa_pss_rsae_sha256) found_rsa_pss = true;
            }
            continue;
        }
        if (extension_type != @backingInt(ExtType.certificate_authorities)) continue;
        found_authorities = true;
        try std.testing.expectEqual(@as(usize, subjects[0].len + subjects[1].len + 6), extension.len);
        var authority_pos: usize = 2;
        for (subjects) |subject| {
            const subject_len = readU16(extension[authority_pos..]);
            authority_pos += 2;
            try std.testing.expectEqual(subject.len, subject_len);
            try std.testing.expectEqualSlices(u8, subject, extension[authority_pos .. authority_pos + subject_len]);
            authority_pos += subject_len;
        }
        try std.testing.expectEqual(extension.len, authority_pos);
    }
    try std.testing.expect(found_authorities);
    try std.testing.expect(found_rsa_pss);
}

test "client authentication EKU accepts client or absent usage and rejects server-only usage" {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const decodePem = struct {
        fn certificate(pem: []const u8, storage: []u8) ![]const u8 {
            const begin = std.mem.indexOf(u8, pem, begin_marker) orelse return error.TestUnexpectedResult;
            const encoded_start = begin + begin_marker.len;
            const encoded_end = std.mem.indexOfPos(u8, pem, encoded_start, end_marker) orelse return error.TestUnexpectedResult;
            const encoded = std.mem.trim(u8, pem[encoded_start..encoded_end], " \t\r\n");
            const der_len = try std.base64.standard.decoderWithIgnore("\r\n").decode(storage, encoded);
            return storage[0..der_len];
        }
    }.certificate;

    var client_cert_der_storage: [512]u8 = undefined;
    const client_cert_der = try decodePem(@embedFile("../quic/testdata/quicz-client-auth.pem"), &client_cert_der_storage);
    try requireClientAuthenticationEku(client_cert_der);
    try std.testing.expectError(error.BadCertificate, requireServerAuthenticationEku(client_cert_der));

    var no_eku_cert_der_storage: [512]u8 = undefined;
    const no_eku_cert_der = try decodePem(@embedFile("../quic/testdata/quicz-client-ca.pem"), &no_eku_cert_der_storage);
    try requireClientAuthenticationEku(no_eku_cert_der);

    var server_cert_der_storage: [512]u8 = undefined;
    const server_cert_der = try decodePem(@embedFile("../quic/testdata/quicz-echo-ca.pem"), &server_cert_der_storage);
    try std.testing.expectError(error.BadCertificate, requireClientAuthenticationEku(server_cert_der));
    try requireServerAuthenticationEku(server_cert_der);
}

test "certificate authority validation requires an explicit CA basic constraint" {
    const certificate_with_ca = [_]u8{
        0x30, 0x29, 0x30, 0x22,
        0x02, 0x01, 0x01, // serialNumber
        0x30, 0x00, // signature
        0x30, 0x00, // issuer
        0x30, 0x00, // validity
        0x30, 0x00, // subject
        0x30, 0x00, // subjectPublicKeyInfo
        0xa3, 0x13,
        0x30, 0x11,
        0x30, 0x0f,
        0x06, 0x03, 0x55, 0x1d, 0x13, // basicConstraints
        0x01, 0x01, 0xff, // critical
        0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, // cA = true
        0x30, 0x00, // signatureAlgorithm
        0x03, 0x01, 0x00, // signatureValue
    };
    try requireCertificateAuthority(&certificate_with_ca);

    var certificate_without_ca = certificate_with_ca;
    certificate_without_ca[37] = 0x00;
    try std.testing.expectError(error.BadCertificate, requireCertificateAuthority(&certificate_without_ca));

    const certificate_with_zero_path_length = [_]u8{
        0x30, 0x2c, 0x30, 0x25,
        0x02, 0x01, 0x01, // serialNumber
        0x30, 0x00, // signature
        0x30, 0x00, // issuer
        0x30, 0x00, // validity
        0x30, 0x00, // subject
        0x30, 0x00, // subjectPublicKeyInfo
        0xa3, 0x16,
        0x30, 0x14,
        0x30, 0x12,
        0x06, 0x03, 0x55, 0x1d, 0x13, // basicConstraints
        0x01, 0x01, 0xff, // critical
        0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00, // cA = true, pathLen = 0
        0x30, 0x00, // signatureAlgorithm
        0x03, 0x01, 0x00, // signatureValue
    };
    try std.testing.expectEqual(@as(?usize, 0), try certificateAuthorityPathLength(&certificate_with_zero_path_length));

    var certificate_with_negative_path_length = certificate_with_zero_path_length;
    certificate_with_negative_path_length[40] = 0xff;
    try std.testing.expectError(error.BadCertificate, certificateAuthorityPathLength(&certificate_with_negative_path_length));
}

test "certificate extensions reject unknown critical extensions" {
    const certificate_with_unknown_extension = [_]u8{
        0x30, 0x25, 0x30, 0x1e,
        0x02, 0x01, 0x01, // serialNumber
        0x30, 0x00, // signature
        0x30, 0x00, // issuer
        0x30, 0x00, // validity
        0x30, 0x00, // subject
        0x30, 0x00, // subjectPublicKeyInfo
        0xa3, 0x0f,
        0x30, 0x0d,
        0x30, 0x0b,
        0x06, 0x02, 0x2a, 0x03, // 1.2.3
        0x01, 0x01, 0xff, // critical
        0x04, 0x02, 0x30,
        0x00,
        0x30, 0x00, // signatureAlgorithm
        0x03, 0x01, 0x00, // signatureValue
    };
    try std.testing.expectError(error.BadCertificate, certificateExtensions(&certificate_with_unknown_extension));

    var certificate_with_noncritical_extension = certificate_with_unknown_extension;
    certificate_with_noncritical_extension[29] = 0x00;
    _ = try certificateExtensions(&certificate_with_noncritical_extension);
}

test "Tls13Handshake server rejects client Finished with wrong verify_data" {
    const seed = @as([32]u8, @splat(0x55));
    const server_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(seed);
    const server_priv = server_kp.secret_key.bytes;

    const alpn = [_][]const u8{"hq-interop"};
    const client_tp = [_]u8{ 0x01, 0x02, 0x03 };
    const server_tp = [_]u8{ 0xAA, 0xBB };
    const cert_der = [_]u8{ 0x30, 0x82, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF };

    var client = Tls13Handshake.initClient(.{
        .alpn = &alpn,
        .server_name = "example.com",
        .skip_cert_verify = true,
    }, &client_tp);
    var server = Tls13Handshake.initServer(.{
        .alpn = &alpn,
        .cert_chain_der = &.{&cert_der},
        .private_key_bytes = &server_priv,
        .private_key_algorithm = .ecdsa_p256_sha256,
    }, &server_tp);

    const client_hello = (try client.step()).send_data.data;
    server.provideData(client_hello);

    var server_initial: [512]u8 = undefined;
    var server_initial_len: usize = 0;
    var server_handshake: [4096]u8 = undefined;
    var server_handshake_len: usize = 0;
    while (true) {
        const action = try server.step();
        switch (action) {
            .send_data => |send_data| {
                if (send_data.level == .initial) {
                    @memcpy(server_initial[server_initial_len..][0..send_data.data.len], send_data.data);
                    server_initial_len += send_data.data.len;
                } else {
                    @memcpy(server_handshake[server_handshake_len..][0..send_data.data.len], send_data.data);
                    server_handshake_len += send_data.data.len;
                }
            },
            .install_keys, ._continue => continue,
            .wait_for_data, .complete => break,
        }
    }
    try std.testing.expect(server_initial_len > 0);
    try std.testing.expect(server_handshake_len > 0);

    client.provideData(server_initial[0..server_initial_len]);
    client.provideData(server_handshake[0..server_handshake_len]);
    var client_finished: [256]u8 = undefined;
    var client_finished_len: usize = 0;
    while (true) {
        const action = try client.step();
        switch (action) {
            .send_data => |send_data| {
                @memcpy(client_finished[client_finished_len..][0..send_data.data.len], send_data.data);
                client_finished_len += send_data.data.len;
            },
            .install_keys, ._continue => continue,
            .wait_for_data, .complete => break,
        }
    }
    try std.testing.expectEqual(@as(usize, 36), client_finished_len);

    client_finished[4] ^= 0xff;
    const transcript_before = server.transcript.current();
    server.provideData(client_finished[0..client_finished_len]);
    try std.testing.expectError(error.BadFinished, server.step());
    try std.testing.expectEqualSlices(u8, &transcript_before, &server.transcript.current());
    try std.testing.expectEqual(HandshakeState.server_wait_client_finished, server.state);
    try std.testing.expect(!server.isComplete());
}

test "Tls13Handshake PSK-selected loopback skips Certificate flight" {
    const alpn = [_][]const u8{"hq-interop"};
    const client_tp = [_]u8{ 0x01, 0x02, 0x03 };
    const server_tp = [_]u8{ 0xaa, 0xbb };
    const psk = @as([secret_len]u8, @splat(0x7a));
    const ticket = [_]u8{ 0xcc, 0xdd, 0xee, 0xff };

    var client = Tls13Handshake.initClientWithPsk(.{
        .alpn = &alpn,
        .server_name = "example.com",
    }, &client_tp, psk);
    @memcpy(client.session_ticket[0..ticket.len], &ticket);
    client.session_ticket_len = ticket.len;
    var server = Tls13Handshake.initServerWithPsk(.{
        .alpn = &alpn,
    }, &server_tp, psk);

    const ch_action = try client.step();
    try std.testing.expectEqual(EncryptionLevel.initial, ch_action.send_data.level);
    server.provideData(ch_action.send_data.data);

    var srv_initial: [512]u8 = undefined;
    var srv_initial_len: usize = 0;
    var srv_hs: [1024]u8 = undefined;
    var srv_hs_len: usize = 0;
    var srv_hs_keys = false;
    var srv_app_keys = false;
    while (true) {
        const action = try server.step();
        switch (action) {
            .send_data => |send| {
                if (send.level == .initial) {
                    @memcpy(srv_initial[srv_initial_len..][0..send.data.len], send.data);
                    srv_initial_len += send.data.len;
                } else {
                    @memcpy(srv_hs[srv_hs_len..][0..send.data.len], send.data);
                    srv_hs_len += send.data.len;
                }
            },
            .install_keys => |keys| {
                if (keys.level == .handshake) srv_hs_keys = true;
                if (keys.level == .application) srv_app_keys = true;
            },
            .wait_for_data, .complete => break,
            ._continue => continue,
        }
    }
    try std.testing.expect(server.psk_selected);
    try std.testing.expect(srv_hs_keys);
    try std.testing.expect(srv_app_keys);
    _ = try serverHelloExtension(srv_initial[0..srv_initial_len], @backingInt(ExtType.pre_shared_key));
    var srv_msg_pos: usize = 0;
    while (srv_msg_pos < srv_hs_len) {
        try std.testing.expect(srv_msg_pos + 4 <= srv_hs_len);
        const msg_type = srv_hs[srv_msg_pos];
        const msg_len = (@as(usize, srv_hs[srv_msg_pos + 1]) << 16) |
            (@as(usize, srv_hs[srv_msg_pos + 2]) << 8) |
            @as(usize, srv_hs[srv_msg_pos + 3]);
        try std.testing.expect(srv_msg_pos + 4 + msg_len <= srv_hs_len);
        try std.testing.expect(msg_type != @backingInt(HandshakeType.certificate));
        try std.testing.expect(msg_type != @backingInt(HandshakeType.certificate_verify));
        srv_msg_pos += 4 + msg_len;
    }

    client.provideData(srv_initial[0..srv_initial_len]);
    client.provideData(srv_hs[0..srv_hs_len]);
    var cli_fin: [256]u8 = undefined;
    var cli_fin_len: usize = 0;
    var cli_hs_keys = false;
    var cli_app_keys = false;
    while (true) {
        const action = try client.step();
        switch (action) {
            .send_data => |send| {
                @memcpy(cli_fin[cli_fin_len..][0..send.data.len], send.data);
                cli_fin_len += send.data.len;
            },
            .install_keys => |keys| {
                if (keys.level == .handshake) cli_hs_keys = true;
                if (keys.level == .application) cli_app_keys = true;
            },
            .wait_for_data, .complete => break,
            ._continue => continue,
        }
    }
    try std.testing.expect(client.psk_selected);
    try std.testing.expect(cli_hs_keys);
    try std.testing.expect(cli_app_keys);
    try std.testing.expectEqual(@as(usize, 36), cli_fin_len);

    server.provideData(cli_fin[0..cli_fin_len]);
    try std.testing.expect(std.meta.activeTag(try server.step()) == ._continue);
    try std.testing.expect(client.isComplete());
    try std.testing.expect(server.isComplete());
    try std.testing.expectEqualSlices(u8, &client.key_schedule.client_app_traffic_secret, &server.key_schedule.client_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.server_app_traffic_secret, &server.key_schedule.server_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &server_tp, client.peer_tp[0..client.peer_tp_len]);
    try std.testing.expectEqualSlices(u8, &client_tp, server.peer_tp[0..server.peer_tp_len]);
}

// ─── Tests for certificate validity-period verification ─────────────

test "verifyServerCertificate surfaces unparseable certificates as BadCertificate" {
    const cert_der = @embedFile("../quic/testdata/test_leaf.der");
    var hs = Tls13Handshake.initClient(.{
        .skip_cert_verify = false,
        .now_sec = 0,
    }, &[_]u8{});
    @memcpy(hs.server_cert[0..cert_der.len], cert_der);
    hs.server_cert_len = cert_der.len;
    // test_leaf.der carries OIDs std.crypto.Certificate does not recognize;
    // verifyServerCertificate must surface parse failure as BadCertificate
    // rather than leaking the inner error.
    try std.testing.expectError(error.BadCertificate, hs.verifyServerCertificate());
}
