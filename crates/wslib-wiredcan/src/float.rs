use std::fmt;

/// An `f32` held as its wire bits, so it compares by bit pattern and a NaN survives a round trip.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WireF32(u32);

impl WireF32 {
    pub const fn get(self) -> f32 {
        f32::from_bits(self.0)
    }

    pub(crate) const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }

    pub(crate) const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

impl From<f32> for WireF32 {
    fn from(value: f32) -> Self {
        Self(value.to_bits())
    }
}

impl fmt::Debug for WireF32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.get(), f)
    }
}
