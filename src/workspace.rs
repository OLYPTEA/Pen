//! Milestone 2: transactional workspace (overlayfs in a user+mount namespace on Linux, CoW
//! staging clone elsewhere), diff computation, atomic apply, and rollback.
//!
//! The staging copy will omit denied files entirely, which also removes most Landlock
//! carve-out splits (see `sandbox::linux`).
