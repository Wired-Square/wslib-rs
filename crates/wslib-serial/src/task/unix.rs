use std::io::Read;

use tokio::io::{Interest, unix::AsyncFd};

use super::{LineSettings, SerialError, SerialOptions};
use crate::claim::{Device, Mode};

pub(super) struct Port {
    fd: AsyncFd<Device>,
    buf: Vec<u8>,
}

impl Port {
    pub(super) fn open(
        path: &str,
        line: LineSettings,
        options: &SerialOptions,
    ) -> Result<Self, SerialError> {
        let device = Device::open(path, line, Mode::ReadOnly, options.exclusive)?;
        // SAFETY: the `AsyncFd` owns `device`, whose descriptor stays open and unchanged until drop.
        let fd = unsafe { AsyncFd::register_with_interest(device, Interest::READABLE) }.map_err(
            |e| SerialError::Open {
                path: path.to_owned(),
                source: e.into(),
            },
        )?;
        Ok(Self {
            fd,
            buf: vec![0; options.read_buffer.max(1)],
        })
    }

    /// Cancel-safe.
    pub(super) async fn read(&mut self) -> Result<Vec<u8>, SerialError> {
        let buf = &mut self.buf;
        match self
            .fd
            .async_io(Interest::READABLE, |device| device.file().read(buf))
            .await
        {
            Ok(0) => Err(SerialError::Closed),
            Ok(n) => Ok(self.buf[..n].to_vec()),
            Err(e) => Err(SerialError::Read(e)),
        }
    }

    pub(super) async fn close(self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parity;

    fn line(baud: u32) -> LineSettings {
        LineSettings {
            baud,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_refuses_rates_above_230400_before_opening() {
        for rate in [460800, 921600, 2000000] {
            let refused = Port::open("/nonexistent", line(rate), &SerialOptions::default());
            assert!(matches!(refused, Err(SerialError::UnsupportedBaud(r)) if r == rate));
        }
    }

    #[test]
    fn a_rate_with_no_constant_is_refused_before_opening() {
        let refused = Port::open("/nonexistent", line(9601), &SerialOptions::default());
        assert!(matches!(refused, Err(SerialError::UnsupportedBaud(9601))));
    }
}
