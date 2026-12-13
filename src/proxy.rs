//! Milestone 2: embedded HTTP/CONNECT proxy enforcing `SandboxPolicy::network.allowed_domains`.
//!
//! Planned shape: bind `127.0.0.1:0`, inject `HTTP(S)_PROXY`/`ALL_PROXY` into the child, allow
//! CONNECT only to allow-listed hosts, and audit every decision for the post-run summary. On
//! Linux, Landlock ABI v4 `ConnectTcp` restricted to the proxy port blocks direct egress.
