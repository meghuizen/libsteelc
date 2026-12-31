//! One source per routine, generic over `Lanes`. Per-tier instantiation happens
//! in the dispatch (runtime table or --tune devirtualization).
pub mod memchr;
pub mod memcmp;
pub mod memcpy;
pub mod memmove;
pub mod memset;
pub mod strchr;
pub mod strcmp;
pub mod strcpy;
pub mod strlen;
pub mod strspn;
pub mod twoway;
pub mod wide;

#[cfg(test)]
mod tests;
