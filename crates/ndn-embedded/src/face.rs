//! Non-blocking face abstraction (`embedded-hal`-style `nb::Result`).

/// Numeric face identifier; `255` is reserved.
pub type FaceId = u8;

/// One non-blocking communication channel (UART / UDP / LoRa / …).
///
/// `recv` and `send` must return `Err(nb::Error::WouldBlock)` rather than
/// block; `send` may return `WouldBlock` to drop the packet under
/// back-pressure (NDN handles retry at the application layer). `face_id`
/// is stable for the face's lifetime.
pub trait Face {
    type Error: core::fmt::Debug;

    /// Writes up to `buf.len()` bytes into `buf` and returns the count.
    fn recv(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error>;

    /// Transmits `buf` as a single packet.
    fn send(&mut self, buf: &[u8]) -> nb::Result<(), Self::Error>;

    fn face_id(&self) -> FaceId;
}

/// Object-safe wrapper; blanket impl covers every `F: Face`.
pub trait ErasedFace {
    fn recv(&mut self, buf: &mut [u8]) -> nb::Result<usize, ()>;
    fn send(&mut self, buf: &[u8]) -> nb::Result<(), ()>;
    fn face_id(&self) -> FaceId;
}

impl<F: Face> ErasedFace for F {
    fn recv(&mut self, buf: &mut [u8]) -> nb::Result<usize, ()> {
        Face::recv(self, buf).map_err(|e| match e {
            nb::Error::WouldBlock => nb::Error::WouldBlock,
            nb::Error::Other(_) => nb::Error::Other(()),
        })
    }

    fn send(&mut self, buf: &[u8]) -> nb::Result<(), ()> {
        Face::send(self, buf).map_err(|e| match e {
            nb::Error::WouldBlock => nb::Error::WouldBlock,
            nb::Error::Other(_) => nb::Error::Other(()),
        })
    }

    fn face_id(&self) -> FaceId {
        Face::face_id(self)
    }
}
