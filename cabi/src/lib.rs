//! The C-ABI export layer. Every function is a thin wrapper around a
//! component; NO logic here, so the C surface is mechanically auditable
//! against `abi`.
#![no_std]

mod alloc;
mod string;
