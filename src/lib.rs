//! # libtiff-rs
//!
//! Memory-safe Rust ports of libtiff 4.7.0's codec-core decoders:
//!   - [`lzw`]  : the LZW decoder (tif_lzw.c) — the 9-12-bit code-table decoder
//!   - [`rle`]  : PackBits, Thunder, and NeXT (tif_packbits.c / tif_thunder.c / tif_next.c)
//!
//! Each is differentially checked against the upstream C build: identical return code, length,
//! unconsumed input and SHA-256 of each decoded buffer ([what the codec check compares](https://github.com/Kaizen-3C/libtiff-rs/blob/main/HARNESS.md#what-the-codec-check-compares)).
//! PackBits and LZW also decode byte-identical pixels end to end against the real libtiff.
//!
//! These are libtiff's separable, pure-C, untrusted-input decompressors; their bounds
//! guards are the codec-overflow CVE surface. The entire crate is `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
// The decoders mirror upstream tif_*.c structure (goto state machines, `_TIFFmemcpy` byte
// loops, index-based table init), which produces a few benign machine-generated patterns.
// Each decoder is differentially checked against upstream; see HARNESS.md.
#![allow(unused_assignments)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::ptr_arg)]
#![allow(clippy::manual_memcpy)]

pub mod decode;
pub mod dirread;
pub mod driver_core;
pub mod geometry;
pub mod lzw;
pub mod rle;

pub use lzw::{lzw_decode, lzw_decode_filled};
pub use rle::{next_decode_mem, packbits_decode, thunder_decode};
