//! On-chain account history from indexers, kept in a durable cache.
//!
//! Plain JSON-RPC cannot list the transactions of an address, so a wallet restored from its phrase needs an indexer.
//! Three sources are supported: Etherscan-compatible APIs (Blockscout, Routescan, Etherscan), the SQD Portal and
//! TronGrid. Rules that hold for all of them:
//!
//! * an error answer, a limit or an outage is never reported as "no transactions";
//! * a failed request never removes anything that was retrieved before;
//! * a page of records and the cursor that covers it are written in one database transaction, so a sync can stop at
//!   any point and continue later without gaps;
//! * indexer data is untrusted. Records start unverified; the caller checks them against its own node.
//!
//! Only public data is stored.

mod cache;
mod etherscan;
mod http;
mod model;
mod sqd;
mod trongrid;

pub use cache::{Cursor, HistoryCache};
pub use etherscan::EtherscanSource;
pub use model::{
    Budget, HistoryError, Kind, Record, SyncReport, SyncState, TronAddressCodec, hex_to_decimal,
};
pub use sqd::SqdSource;
pub use trongrid::TronGridSource;
