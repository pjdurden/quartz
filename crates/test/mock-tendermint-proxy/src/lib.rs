//! [`TendermintProxyService`] implementations for use in [`quartz-mock-consensus`] tests.

mod proxy;
mod stub;

pub use crate::{proxy::TestNodeProxy, stub::StubProxy};
