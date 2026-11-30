use qrcode::types::QrError;
use qrcode::{Color, EcLevel, QrCode};

use crate::{ComposeError, Raster};

const DEFAULT_MIN_MODULE_DOTS: u16 = 2;
const STANDARD_QUIET_ZONE: u8 = 4;
const QUIET_SIDES: u32 = 2;

/// How much of a QR code can be lost and still be read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ErrorCorrection {
    /// About 7% of the code.
    Low,
    /// About 15% of the code.
    #[default]
    Medium,
    /// About 25% of the code.
    Quartile,
    /// About 30% of the code.
    High,
}

/// A QR code in the smallest version that holds its data, as large as fits the stock.
///
/// The smallest module is a count of dots, so its size on the label follows
/// the printer's resolution; the default was only measured at 180 dpi.
///
/// The code and its quiet zone are a square centred across the stock, the odd
/// dot below, with every module the largest whole number of dots at which the
/// square fits the media's printable dots.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Qr {
    /// The bytes to encode.
    pub data: Vec<u8>,
    /// How much of the code can be lost and still be read.
    pub correction: ErrorCorrection,
    /// The smallest module the code may be drawn with, in dots of the printer's own resolution.
    pub min_module_dots: u16,
    /// The blank modules on every side of the code.
    pub quiet_zone: u8,
}

impl Qr {
    /// A code of `data` at medium error correction, with modules of 2 dots or more and a quiet zone of 4 modules.
    pub fn new(data: impl Into<Vec<u8>>) -> Self {
        Self {
            data: data.into(),
            correction: ErrorCorrection::default(),
            min_module_dots: DEFAULT_MIN_MODULE_DOTS,
            quiet_zone: STANDARD_QUIET_ZONE,
        }
    }

    /// The same code at `correction`.
    pub fn with_correction(mut self, correction: ErrorCorrection) -> Self {
        self.correction = correction;
        self
    }

    /// The same code, refused where its modules would be smaller than `dots` of the printer's own resolution.
    pub fn with_min_module_dots(mut self, dots: u16) -> Self {
        self.min_module_dots = dots;
        self
    }

    /// The same code with `modules` blank modules on every side.
    pub fn with_quiet_zone(mut self, modules: u8) -> Self {
        self.quiet_zone = modules;
        self
    }
}

pub(crate) struct Symbol {
    dark: Vec<bool>,
    modules: usize,
    quiet_zone: usize,
    module_dots: usize,
    side_dots: u16,
}

impl Symbol {
    pub(crate) fn fit(qr: &Qr, printable: u16) -> Result<Self, ComposeError> {
        if qr.data.is_empty() {
            return Err(ComposeError::CodeEmpty);
        }
        if qr.min_module_dots == 0 {
            return Err(ComposeError::CodeNoModuleSize);
        }
        let level = match qr.correction {
            ErrorCorrection::Low => EcLevel::L,
            ErrorCorrection::Medium => EcLevel::M,
            ErrorCorrection::Quartile => EcLevel::Q,
            ErrorCorrection::High => EcLevel::H,
        };
        let code =
            QrCode::with_error_correction_level(&qr.data, level).map_err(|error| match error {
                QrError::DataTooLong => ComposeError::CodeDataTooLong,
                other => ComposeError::CodeNotEncoded(other),
            })?;
        let modules = code.width();
        let side = modules as u32 + QUIET_SIDES * u32::from(qr.quiet_zone);
        let module_dots = u32::from(printable) / side;
        if module_dots < u32::from(qr.min_module_dots) {
            return Err(ComposeError::CodeTooSmall {
                needed_dots: side * u32::from(qr.min_module_dots),
                printable_dots: printable,
            });
        }
        let dark = code
            .into_colors()
            .into_iter()
            .map(|colour| colour == Color::Dark)
            .collect();
        Ok(Self {
            dark,
            modules,
            quiet_zone: usize::from(qr.quiet_zone),
            module_dots: module_dots as usize,
            side_dots: (side * module_dots) as u16,
        })
    }

    pub(crate) fn extent(&self) -> usize {
        usize::from(self.side_dots)
    }

    pub(crate) fn draw(&self, raster: &mut Raster, start: usize) {
        let top = usize::from((raster.height() - self.side_dots) / 2);
        let dark = self.dark.iter().enumerate().filter(|(_, dark)| **dark);
        for (index, _) in dark {
            let left = start + (self.quiet_zone + index % self.modules) * self.module_dots;
            let upper = top + (self.quiet_zone + index / self.modules) * self.module_dots;
            for along in left..left + self.module_dots {
                for across in upper..upper + self.module_dots {
                    raster
                        .set(along, across as u16, true)
                        .expect("a code's modules lie inside its square and the printable dots");
                }
            }
        }
    }
}
