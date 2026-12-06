//! Compression Support for QSSH
//!
//! Implements zlib, zstd, and lz4 compression algorithms for bandwidth optimization.
//!
//! All three are written in Rust (flate2 on miniz_oxide, ruzstd, lz4_flex): none of them
//! compiles or links the C libraries. The formats are the standard ones, so data written
//! by the C libraries is read here and the reverse.

use std::io::{Read, Write};
use flate2::Compression as ZlibLevel;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder as ZlibWriteEncoder;
use crate::{Result, QsshError};

/// The largest output the LZ4 and Zstandard decoders will produce.
///
/// A compressed message states or implies its own size. Without a bound, four bytes are
/// enough to ask the LZ4 decoder for 4 GiB.
pub const MAX_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024;

/// Compression algorithms supported by QSSH
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionAlgorithm {
    /// No compression
    None,
    /// Standard zlib compression (SSH compatible)
    Zlib,
    /// Zstandard compression (better ratio)
    Zstd,
    /// LZ4 compression (fastest)
    Lz4,
    /// Delayed compression (after authentication)
    Delayed,
}

impl CompressionAlgorithm {
    /// Parse compression algorithm from string
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "none" => Self::None,
            "zlib" => Self::Zlib,
            "zlib@openssh.com" => Self::Zlib,
            "zstd" => Self::Zstd,
            "zstd@openssh.com" => Self::Zstd,
            "lz4" => Self::Lz4,
            "lz4@openssh.com" => Self::Lz4,
            "delayed" | "zlib@openssh.com,zlib" => Self::Delayed,
            _ => Self::None,
        }
    }

    /// Get algorithm name for SSH negotiation
    pub fn to_ssh_name(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Zlib => "zlib@openssh.com",
            Self::Zstd => "zstd@openssh.com",
            Self::Lz4 => "lz4@openssh.com",
            Self::Delayed => "zlib@openssh.com,zlib",
        }
    }

    /// Check if compression is enabled
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Compression context for a connection
pub struct CompressionContext {
    /// Algorithm in use
    algorithm: CompressionAlgorithm,
    /// Compression level (1-9)
    level: u32,
    /// Whether compression is active
    active: bool,
    /// Compression statistics
    stats: CompressionStats,
}

/// Compression statistics
#[derive(Debug, Default, Clone)]
pub struct CompressionStats {
    /// Total uncompressed bytes sent
    pub bytes_sent_raw: u64,
    /// Total compressed bytes sent
    pub bytes_sent_compressed: u64,
    /// Total uncompressed bytes received
    pub bytes_received_raw: u64,
    /// Total compressed bytes received
    pub bytes_received_compressed: u64,
    /// Number of packets compressed
    pub packets_compressed: u64,
    /// Number of packets decompressed
    pub packets_decompressed: u64,
}

impl CompressionStats {
    /// Calculate compression ratio for sent data
    pub fn sent_ratio(&self) -> f64 {
        if self.bytes_sent_raw == 0 {
            1.0
        } else {
            self.bytes_sent_compressed as f64 / self.bytes_sent_raw as f64
        }
    }

    /// Calculate compression ratio for received data
    pub fn received_ratio(&self) -> f64 {
        if self.bytes_received_raw == 0 {
            1.0
        } else {
            self.bytes_received_compressed as f64 / self.bytes_received_raw as f64
        }
    }

    /// Get total bytes saved
    pub fn bytes_saved(&self) -> i64 {
        let sent_saved = self.bytes_sent_raw as i64 - self.bytes_sent_compressed as i64;
        let received_saved = self.bytes_received_raw as i64 - self.bytes_received_compressed as i64;
        sent_saved + received_saved
    }
}

impl CompressionContext {
    /// Create new compression context
    pub fn new(algorithm: CompressionAlgorithm, level: u32) -> Self {
        Self {
            algorithm,
            level: level.clamp(1, 9),
            active: algorithm.is_enabled(),
            stats: CompressionStats::default(),
        }
    }

    /// Enable compression (for delayed compression)
    pub fn enable(&mut self) {
        if self.algorithm == CompressionAlgorithm::Delayed {
            self.algorithm = CompressionAlgorithm::Zlib;
            self.active = true;
        }
    }

    /// Compress data
    pub fn compress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if !self.active || self.algorithm == CompressionAlgorithm::None {
            return Ok(data.to_vec());
        }

        let compressed = match self.algorithm {
            CompressionAlgorithm::Zlib => self.compress_zlib(data)?,
            CompressionAlgorithm::Zstd => self.compress_zstd(data)?,
            CompressionAlgorithm::Lz4 => self.compress_lz4(data)?,
            _ => data.to_vec(),
        };

        // Update statistics
        self.stats.bytes_sent_raw += data.len() as u64;
        self.stats.bytes_sent_compressed += compressed.len() as u64;
        self.stats.packets_compressed += 1;

        Ok(compressed)
    }

    /// Decompress data
    pub fn decompress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if !self.active || self.algorithm == CompressionAlgorithm::None {
            return Ok(data.to_vec());
        }

        let decompressed = match self.algorithm {
            CompressionAlgorithm::Zlib => self.decompress_zlib(data)?,
            CompressionAlgorithm::Zstd => self.decompress_zstd(data)?,
            CompressionAlgorithm::Lz4 => self.decompress_lz4(data)?,
            _ => data.to_vec(),
        };

        // Update statistics
        self.stats.bytes_received_compressed += data.len() as u64;
        self.stats.bytes_received_raw += decompressed.len() as u64;
        self.stats.packets_decompressed += 1;

        Ok(decompressed)
    }

    /// Compress using zlib
    fn compress_zlib(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut encoder = ZlibWriteEncoder::new(Vec::new(), ZlibLevel::new(self.level));
        encoder.write_all(data)
            .map_err(|e| QsshError::Protocol(format!("Zlib compression failed: {}", e)))?;
        encoder.finish()
            .map_err(|e| QsshError::Protocol(format!("Zlib compression finish failed: {}", e)))
    }

    /// Decompress using zlib
    fn decompress_zlib(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut decoder = ZlibDecoder::new(data);
        let mut result = Vec::new();
        decoder.read_to_end(&mut result)
            .map_err(|e| QsshError::Protocol(format!("Zlib decompression failed: {}", e)))?;
        Ok(result)
    }

    /// Compress using zstd, into one standard Zstandard frame.
    ///
    /// The Rust encoder has a single working level, close to level 1 of the C library,
    /// so the context's level does not apply here: the output is larger than what the C
    /// library gave at level 6, and any Zstandard decoder reads it.
    fn compress_zstd(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(ruzstd::encoding::compress_to_vec(
            data,
            ruzstd::encoding::CompressionLevel::Fastest,
        ))
    }

    /// Decompress one Zstandard frame, up to `MAX_DECOMPRESSED_SIZE` bytes of output.
    fn decompress_zstd(&self, data: &[u8]) -> Result<Vec<u8>> {
        let failed = |e: &dyn std::fmt::Display| {
            QsshError::Protocol(format!("Zstd decompression failed: {}", e))
        };
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(data).map_err(|e| failed(&e))?;
        let mut result = Vec::new();
        (&mut decoder)
            .take(MAX_DECOMPRESSED_SIZE as u64 + 1)
            .read_to_end(&mut result)
            .map_err(|e| failed(&e))?;
        if result.len() > MAX_DECOMPRESSED_SIZE {
            return Err(failed(&"the data is larger than this decoder accepts"));
        }
        Ok(result)
    }

    /// Compress using lz4: one LZ4 block behind its uncompressed size, four bytes,
    /// little endian. This is the layout the C library's binding wrote.
    fn compress_lz4(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_DECOMPRESSED_SIZE {
            return Err(QsshError::Protocol(
                "LZ4 compression failed: the data is larger than the decoder accepts".into(),
            ));
        }
        Ok(lz4_flex::block::compress_prepend_size(data))
    }

    /// Decompress one size-prefixed LZ4 block, up to `MAX_DECOMPRESSED_SIZE` bytes of output.
    fn decompress_lz4(&self, data: &[u8]) -> Result<Vec<u8>> {
        let failed = |e: &dyn std::fmt::Display| {
            QsshError::Protocol(format!("LZ4 decompression failed: {}", e))
        };
        let (size, block) = lz4_flex::block::uncompressed_size(data).map_err(|e| failed(&e))?;
        if size > MAX_DECOMPRESSED_SIZE {
            return Err(failed(&"the stated size is larger than this decoder accepts"));
        }
        lz4_flex::block::decompress(block, size).map_err(|e| failed(&e))
    }

    /// Get compression statistics
    pub fn stats(&self) -> &CompressionStats {
        &self.stats
    }

    /// Reset statistics
    pub fn reset_stats(&mut self) {
        self.stats = CompressionStats::default();
    }
}

/// Compression negotiation for SSH handshake
pub struct CompressionNegotiator {
    /// Client compression preferences
    client_algorithms: Vec<CompressionAlgorithm>,
    /// Server compression preferences
    server_algorithms: Vec<CompressionAlgorithm>,
}

impl Default for CompressionNegotiator {
    fn default() -> Self {
        Self::new()
    }
}

impl CompressionNegotiator {
    /// Create new negotiator with default preferences
    pub fn new() -> Self {
        Self {
            client_algorithms: vec![
                CompressionAlgorithm::Lz4,    // Fastest
                CompressionAlgorithm::Zstd,   // Best ratio
                CompressionAlgorithm::Zlib,   // Standard
                CompressionAlgorithm::None,   // Fallback
            ],
            server_algorithms: vec![
                CompressionAlgorithm::Lz4,
                CompressionAlgorithm::Zstd,
                CompressionAlgorithm::Zlib,
                CompressionAlgorithm::None,
            ],
        }
    }

    /// Set client preferences
    pub fn set_client_preferences(&mut self, algorithms: Vec<CompressionAlgorithm>) {
        self.client_algorithms = algorithms;
    }

    /// Set server preferences
    pub fn set_server_preferences(&mut self, algorithms: Vec<CompressionAlgorithm>) {
        self.server_algorithms = algorithms;
    }

    /// Negotiate compression algorithm
    pub fn negotiate(&self) -> CompressionAlgorithm {
        // Find first matching algorithm
        for client_algo in &self.client_algorithms {
            for server_algo in &self.server_algorithms {
                if client_algo == server_algo {
                    return *client_algo;
                }
            }
        }

        // Default to no compression if no match
        CompressionAlgorithm::None
    }

    /// Get algorithm list for SSH packet
    pub fn get_algorithm_list(algorithms: &[CompressionAlgorithm]) -> String {
        algorithms
            .iter()
            .map(|a| a.to_ssh_name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Adaptive compression that adjusts based on network conditions
pub struct AdaptiveCompression {
    /// Current compression context
    context: CompressionContext,
    /// Minimum data size to compress (bytes)
    min_compress_size: usize,
    /// Maximum compression level
    max_level: u32,
    /// Minimum compression level
    min_level: u32,
    /// Target compression ratio
    target_ratio: f64,
    /// Adaptation interval (packets)
    adapt_interval: u64,
    /// Packets since last adaptation
    packets_since_adapt: u64,
}

impl AdaptiveCompression {
    /// Create new adaptive compression
    pub fn new(algorithm: CompressionAlgorithm) -> Self {
        Self {
            context: CompressionContext::new(algorithm, 6),
            min_compress_size: 1024,  // Don't compress small packets
            max_level: 9,
            min_level: 1,
            target_ratio: 0.7,  // Target 30% reduction
            adapt_interval: 100,  // Adapt every 100 packets
            packets_since_adapt: 0,
        }
    }

    /// Compress with adaptation
    pub fn compress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        // Skip compression for small data
        if data.len() < self.min_compress_size {
            return Ok(data.to_vec());
        }

        let result = self.context.compress(data)?;

        // Check if we should adapt
        self.packets_since_adapt += 1;
        if self.packets_since_adapt >= self.adapt_interval {
            self.adapt();
            self.packets_since_adapt = 0;
        }

        Ok(result)
    }

    /// Decompress data
    pub fn decompress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.context.decompress(data)
    }

    /// Adapt compression level based on performance
    fn adapt(&mut self) {
        let ratio = self.context.stats().sent_ratio();

        if ratio > self.target_ratio && self.context.level < self.max_level {
            // Compression not effective enough, increase level
            self.context.level += 1;
        } else if ratio < self.target_ratio * 0.8 && self.context.level > self.min_level {
            // Compression too aggressive, decrease level
            self.context.level -= 1;
        }
    }

    /// Get compression statistics
    pub fn stats(&self) -> &CompressionStats {
        self.context.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compression_algorithms() {
        assert_eq!(CompressionAlgorithm::from_str("zlib"), CompressionAlgorithm::Zlib);
        assert_eq!(CompressionAlgorithm::from_str("none"), CompressionAlgorithm::None);
        assert_eq!(CompressionAlgorithm::from_str("lz4"), CompressionAlgorithm::Lz4);
        assert_eq!(CompressionAlgorithm::from_str("unknown"), CompressionAlgorithm::None);
    }

    #[test]
    fn test_zlib_compression() {
        let mut ctx = CompressionContext::new(CompressionAlgorithm::Zlib, 6);

        let data = b"Hello, this is test data that should compress well because it has repetition repetition repetition!";
        let compressed = ctx.compress(data).unwrap();
        assert!(compressed.len() < data.len());

        let decompressed = ctx.decompress(&compressed).unwrap();
        assert_eq!(decompressed, data);
    }

    /// The text the reference outputs below were made from.
    fn reference_text() -> Vec<u8> {
        let mut text = Vec::new();
        for i in 0..48u32 {
            text.extend_from_slice(
                format!(
                    "line {:02}: the quick brown fox jumps over the lazy dog, again\n",
                    i % 9
                )
                .as_bytes(),
            );
        }
        text
    }

    // What the C libraries wrote for `reference_text()`: lz4 1.10.0 (crate lz4 1.28.1,
    // default mode, size prepended) and zstd 1.5.7 (crate zstd 0.13.3, level 6). These
    // are the two crates qssh used up to 0.7.1. Compressed test text, nothing secret.
    const LZ4_FROM_C: &str = "400b0000f1186c696e652030303a2074686520717569636b2062726f776e20666f78206a756d7073206f7665721f00f2016c617a7920646f672c20616761696e0a3c001f313c00281f323c00281f333c00281f343c00281f353c00281f363c00281f373c00281f383c00280f1c02ffffffffffffffffff0f506761696e0a";
    const ZSTD_FROM_C: &str = "28b52ffd0058fd0200f4036c696e652030303a2074686520717569636b2062726f776e20666f78206a756d7073206f7665726c617a7920646f672c20616761696e0a31323334353637380b20803397071bf9e0034a0789a124900e240649403a2099df808beb9301";

    #[test]
    fn lz4_and_zstd_round_trip() {
        let text = reference_text();
        let empty: &[u8] = &[];
        let one: &[u8] = &[7];
        let noise: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        for algorithm in [CompressionAlgorithm::Lz4, CompressionAlgorithm::Zstd] {
            for data in [empty, one, &text[..], &noise[..]] {
                let mut ctx = CompressionContext::new(algorithm, 6);
                let compressed = ctx.compress(data).unwrap();
                assert_eq!(ctx.decompress(&compressed).unwrap(), data, "{algorithm:?}");
            }
            let mut ctx = CompressionContext::new(algorithm, 6);
            assert!(ctx.compress(&text).unwrap().len() < text.len() / 4, "{algorithm:?}");
        }
    }

    #[test]
    fn what_the_c_libraries_wrote_is_still_read() {
        let text = reference_text();
        assert_eq!(text.len(), 2880);
        let mut lz4 = CompressionContext::new(CompressionAlgorithm::Lz4, 6);
        assert_eq!(lz4.decompress(&hex::decode(LZ4_FROM_C).unwrap()).unwrap(), text);
        let mut zstd = CompressionContext::new(CompressionAlgorithm::Zstd, 6);
        assert_eq!(zstd.decompress(&hex::decode(ZSTD_FROM_C).unwrap()).unwrap(), text);
    }

    #[test]
    fn lz4_is_written_as_the_c_library_wrote_it() {
        // Four bytes of size, little endian, then one LZ4 block. The block need not be
        // byte for byte the C library's; the layout must be.
        let text = reference_text();
        let mut ctx = CompressionContext::new(CompressionAlgorithm::Lz4, 6);
        let compressed = ctx.compress(&text).unwrap();
        assert_eq!(compressed[..4], (text.len() as u32).to_le_bytes());
        assert_eq!(compressed[..4], hex::decode(LZ4_FROM_C).unwrap()[..4]);
    }

    #[test]
    fn a_decoder_is_not_talked_into_a_huge_allocation_or_a_panic() {
        let mut lz4 = CompressionContext::new(CompressionAlgorithm::Lz4, 6);
        let mut zstd = CompressionContext::new(CompressionAlgorithm::Zstd, 6);

        // Four bytes that state 4 GiB.
        assert!(lz4.decompress(&[0xff, 0xff, 0xff, 0xff, 0x00]).is_err());
        // A stated size one above the bound.
        let mut over = ((MAX_DECOMPRESSED_SIZE + 1) as u32).to_le_bytes().to_vec();
        over.push(0);
        assert!(lz4.decompress(&over).is_err());

        // A stated size smaller than the block really holds.
        let mut short = hex::decode(LZ4_FROM_C).unwrap();
        short[..4].copy_from_slice(&100u32.to_le_bytes());
        assert!(lz4.decompress(&short).is_err());

        // Truncated and nonsense input, at every length.
        let good_lz4 = hex::decode(LZ4_FROM_C).unwrap();
        let good_zstd = hex::decode(ZSTD_FROM_C).unwrap();
        for cut in 0..good_lz4.len() {
            let _ = lz4.decompress(&good_lz4[..cut]);
        }
        for cut in 0..good_zstd.len() {
            assert!(zstd.decompress(&good_zstd[..cut]).is_err(), "cut at {cut}");
        }
        for i in 0..good_zstd.len() {
            let mut flipped = good_zstd.clone();
            flipped[i] ^= 0x55;
            let _ = zstd.decompress(&flipped);
        }
        for i in 0..good_lz4.len() {
            let mut flipped = good_lz4.clone();
            flipped[i] ^= 0x55;
            let _ = lz4.decompress(&flipped);
        }
        assert!(zstd.decompress(b"not a zstandard frame").is_err());
    }

    #[test]
    fn test_compression_stats() {
        let mut ctx = CompressionContext::new(CompressionAlgorithm::Zlib, 6);

        let data = vec![b'A'; 1000];
        let _compressed = ctx.compress(&data).unwrap();

        let stats = ctx.stats();
        assert_eq!(stats.bytes_sent_raw, 1000);
        assert!(stats.bytes_sent_compressed < 1000);
        assert!(stats.sent_ratio() < 1.0);
        assert!(stats.bytes_saved() > 0);
    }

    #[test]
    fn test_compression_negotiation() {
        let mut negotiator = CompressionNegotiator::new();

        negotiator.set_client_preferences(vec![
            CompressionAlgorithm::Zlib,
            CompressionAlgorithm::None,
        ]);

        negotiator.set_server_preferences(vec![
            CompressionAlgorithm::Lz4,
            CompressionAlgorithm::Zlib,
        ]);

        let result = negotiator.negotiate();
        assert_eq!(result, CompressionAlgorithm::Zlib);
    }

    #[test]
    fn test_adaptive_compression() {
        let mut adaptive = AdaptiveCompression::new(CompressionAlgorithm::Zlib);

        // Small data should not be compressed
        let small_data = b"small";
        let result = adaptive.compress(small_data).unwrap();
        assert_eq!(result, small_data);

        // Large repetitive data should be compressed
        let large_data = vec![b'B'; 2000];
        let compressed = adaptive.compress(&large_data).unwrap();
        assert!(compressed.len() < large_data.len());
    }
}

/// Kani bounded model checking harnesses for compression module.
///
/// Verifies integer cast safety for compression statistics counters.
///
/// Run with: `cargo kani --harness <harness_name>`
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // ── Step 6: Integer Cast Safety ────────────────────────────────────────

    /// Proves the `len() as u64` casts in compress/decompress statistics
    /// (lines 148-150, 169-171) never truncate on any platform.
    /// On 64-bit: usize == u64, trivially safe.
    /// On 32-bit: usize <= u32::MAX < u64::MAX, also safe.
    #[kani::proof]
    fn proof_compression_stats_no_overflow() {
        let data_len: usize = kani::any();
        kani::assume(data_len <= 1024 * 1024 * 1024); // 1 GB bound

        let as_u64 = data_len as u64;
        assert_eq!(as_u64 as usize, data_len);

        // Also verify stats accumulation doesn't overflow
        let current: u64 = kani::any();
        kani::assume(current <= u64::MAX - as_u64);
        let accumulated = current + as_u64;
        assert!(accumulated >= current);
    }

    /// Proves the bytes_saved() calculation in CompressionStats
    /// handles the i64 cast correctly (no unexpected sign issues).
    #[kani::proof]
    fn proof_compression_bytes_saved_no_overflow() {
        let raw: u64 = kani::any();
        let compressed: u64 = kani::any();
        kani::assume(raw <= i64::MAX as u64);
        kani::assume(compressed <= i64::MAX as u64);

        let saved = raw as i64 - compressed as i64;
        // saved can be negative (compression expanded the data) — that's OK
        // Just verify no undefined behavior in the subtraction
        if raw >= compressed {
            assert!(saved >= 0);
        } else {
            assert!(saved < 0);
        }
    }
}