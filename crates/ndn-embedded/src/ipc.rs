//! App-to-forwarder messages for use with `heapless::spsc::Queue`. Stack
//! buffers are sized to match the forwarder's expected MTU.

#[derive(Clone, Debug)]
pub enum AppRequest {
    SendInterest { wire: [u8; 256], len: usize },
    SendData { wire: [u8; 512], len: usize },
}

#[derive(Clone, Debug)]
pub enum AppResponse {
    Data {
        wire: [u8; 512],
        len: usize,
    },
    Timeout {
        /// FNV-1a of the Interest Name; ties response to request.
        name_hash: u64,
    },
    Nack {
        name_hash: u64,
        reason: u64,
    },
}
