# Changelog

## 0.1.0

- `Media`, the printable dots and resolution of the stock a printer holds, and
  its width where known, made with `Media::new` and `Media::with_width_mm`,
  with `Media::same_dots`, whether a raster composed for one prints on
  another, and `Raster`, a 1-bit image made for one `Media`. `Raster::blank` refuses a
  raster whose dots take more than `Raster::MAX_BYTES`, 16 MiB, with
  `RasterTooLong`.
- `Label`, a row of `Text`, `Qr` codes and gaps along the stock, and
  `compose`, which lays one out as a `Raster` exactly as long as its
  elements. `TextHeight` is `Fill`, the largest size at which the text's
  own ink fits the printable dots and never more than four times them, or
  `Capitals`, a capital height in dots. `Align` places the ink of a `Fill`
  text and the capital box of a `Capitals` text, moved the fewest rows
  that keep its ink on the stock, so `Capitals` texts with the same value
  and alignment share a baseline whenever none had to move. `ComposeError`
  names what cannot be drawn as described: a character with no glyph, a
  control character, a soft hyphen or a combining mark (`Undrawable`), and
  a label, a row of text or a glyph larger than a raster can be, among
  them.
- `Qr`, a QR code of any bytes at one of four `ErrorCorrection` levels, in
  the smallest version that holds them. Its modules are the largest whole
  number of dots at which the code and its quiet zone fit the printable
  dots. The caller owns the smallest module, 2 dots unless set, and the
  quiet zone, 4 modules unless set; a code that does not fit within them
  is refused with `ComposeError::CodeTooSmall`. Measured on 9 mm tape at
  180 dpi, 2-dot modules with a quiet zone of 2 modules scan with a phone
  camera; 1-dot modules are untested.
- Text is set in the bundled Atkinson Hyperlegible Bold, kerned from the
  font's pair table and thresholded to 1 bit at half coverage. The font is
  under the SIL Open Font License 1.1, so the crate's licence is
  `MIT AND OFL-1.1`.
- `Printer`, a label printer of any make or transport: the `Media` it holds
  now, a print of a `Raster` with a `Cut` that answers `Printed::Cut` or
  `Printed::Held`, and an eject that delivers whatever label is held. What
  each costs in stock is the implementation's to document. Progress is a
  `Phase` given to a sink the caller supplies. Its futures are `Send` and
  name no runtime. Its error answers `Failure::kind`, a `FailureKind` that
  code written against any `Printer` can act on, and `Failure::job`, a
  `JobSent` that is `No` only where no byte of the job reached the printer,
  so a retry is safe only then. A `&mut` borrow of a `Printer` is one.
- `Session`, a `Printer` and the `Held` state of what it holds across a run
  of chained labels, kept from each print's and eject's outcome and its
  error's `JobSent` and kind, and unknown after a print or an eject dropped
  once started. Its `finish` ejects only a label known to wait.
- `ptouch`, the Brother P-touch raster protocol, sans-io: a `Head` made with
  `Head::new`, the status request, the 32-byte status record with its faults,
  media and `StatusPhase`, the media of each tape width, also from
  `tape_media` without a printer, the job that prints a raster cut at its end
  or chained with a margin at each end, and the eject. Only 9 mm tape and the
  records of a print without a fault were seen from a printer; the README
  lists what was measured and what was not.
- `ptouch::Conversation`, the exchange that carries a status request, a job or
  an eject through, as a state machine with no transport and no clock. It
  sends no job to a printer that holds no tape, incompatible tape or a tape of
  unknown width, reports a fault, is still printing an earlier job, or holds
  media of other printable dots or resolution than the raster was composed
  for, whatever the widths. It fails on a fault, an error record or a
  turned-off record at any point after the job is sent, counts a record as the
  job's only once the job's send has been handed out and says with
  `job_sent` whether it has, waits for a cooling
  head, takes silence after printing completed as success, reads once more
  after a send abandoned at its deadline, and names every limit as a constant.
- The `serde` feature: `Serialize` and `Deserialize` for `Media`, `Cut`,
  `Printed`, `Phase`, `FailureKind`, `JobSent` and `Held`, their variants in
  snake case.
- The `transport` feature: `ptouch::usb::UsbPrinter`, a `Printer` for the
  PT-P700 over USB on Linux and macOS, found by serial number on every
  call, which gives the records an earlier operation left waiting to the
  conversation, and `ptouch::usb::printers()`. macOS is untested. On other targets
  the feature compiles to nothing.
