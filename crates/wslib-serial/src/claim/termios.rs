use std::{
    io, mem,
    os::fd::{AsRawFd, BorrowedFd},
};

use super::{Mode, ok};
use crate::{LineSettings, Parity};

const MIN_BYTES: libc::cc_t = 1;
const NO_TIMER: libc::cc_t = 0;

fn control_flags(line: LineSettings) -> libc::tcflag_t {
    let size = match line.data_bits {
        5 => libc::CS5,
        6 => libc::CS6,
        7 => libc::CS7,
        _ => libc::CS8,
    };
    let parity = match line.parity {
        Parity::None => 0,
        Parity::Even => libc::PARENB,
        Parity::Odd => libc::PARENB | libc::PARODD,
    };
    let stop = if line.stop_bits == 2 { libc::CSTOPB } else { 0 };
    libc::CREAD | libc::CLOCAL | size | parity | stop
}

pub(super) fn shape(
    fd: BorrowedFd<'_>,
    line: LineSettings,
    speed: libc::speed_t,
    mode: Mode,
) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let queues = match mode {
        Mode::ReadOnly => libc::TCIFLUSH,
        Mode::ReadWrite => libc::TCIOFLUSH,
    };
    // SAFETY: `fd` is borrowed open for the whole of this function, and `t` is
    // a termios the kernel filled before any use.
    unsafe {
        let mut t: libc::termios = mem::zeroed();
        ok(libc::tcgetattr(fd, &mut t))?;
        t.c_iflag = 0;
        t.c_oflag = 0;
        t.c_lflag = 0;
        t.c_cflag = control_flags(line);
        ok(libc::cfsetspeed(&mut t, speed))?;
        t.c_cc[libc::VMIN] = MIN_BYTES;
        t.c_cc[libc::VTIME] = NO_TIMER;
        ok(libc::tcsetattr(fd, libc::TCSANOW, &t))?;
        ok(libc::tcflush(fd, queues))
    }
}

pub(super) fn baud(rate: u32) -> Option<libc::speed_t> {
    Some(match rate {
        50 => libc::B50,
        75 => libc::B75,
        110 => libc::B110,
        134 => libc::B134,
        150 => libc::B150,
        200 => libc::B200,
        300 => libc::B300,
        600 => libc::B600,
        1200 => libc::B1200,
        1800 => libc::B1800,
        2400 => libc::B2400,
        4800 => libc::B4800,
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115200 => libc::B115200,
        230400 => libc::B230400,
        #[cfg(target_os = "linux")]
        460800 => libc::B460800,
        #[cfg(target_os = "linux")]
        500000 => libc::B500000,
        #[cfg(target_os = "linux")]
        576000 => libc::B576000,
        #[cfg(target_os = "linux")]
        921600 => libc::B921600,
        #[cfg(target_os = "linux")]
        1000000 => libc::B1000000,
        #[cfg(target_os = "linux")]
        1152000 => libc::B1152000,
        #[cfg(target_os = "linux")]
        1500000 => libc::B1500000,
        #[cfg(target_os = "linux")]
        2000000 => libc::B2000000,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_rates_map_to_their_kernel_constant() {
        assert_eq!(baud(9600), Some(libc::B9600));
        assert_eq!(baud(115200), Some(libc::B115200));
        assert_eq!(baud(230400), Some(libc::B230400));
        assert_eq!(baud(9601), None);
        assert_eq!(baud(0), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_maps_rates_above_230400() {
        assert_eq!(baud(460800), Some(libc::B460800));
        assert_eq!(baud(921600), Some(libc::B921600));
        assert_eq!(baud(2000000), Some(libc::B2000000));
    }
}
