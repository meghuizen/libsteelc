//! One source per routine, generic over `Lanes`. Per-tier instantiation happens
//! in the dispatch (runtime table or --tune devirtualization).
pub mod memchr;
pub mod memcmp;
pub mod memcpy;
pub mod memset;
pub mod strcmp;
pub mod strlen;

#[cfg(test)]
mod tests;
