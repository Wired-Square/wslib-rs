# wslib-label

A label, the 1-bit raster it composes to, the `Printer` that prints it, and a
Brother P-touch printer over USB.

**Not pure Rust.** `fonts/` ships Atkinson Hyperlegible Bold, embedded in the
crate, with its licence beside it.

`Media` is what a printer says about the stock it holds: the printable dots
across it, the dots per inch, and its nominal width in millimetres as the
printer reports it, where that is known (3.5 mm tape is taken to be reported
as 4, which is unconfirmed). It is
made with `Media::new`, of no known width, and `Media::with_width_mm` gives it
one; stock cut to a length, and a resolution that differs across and along the
stock, are not yet described. A `Raster` is made for one `Media`, as tall as
its printable dots and any number of dots long. Its positions are (along,
across): along 0 is the left end of the label as it is read, and across 0 is
the top of upright text. A raster's dots take at most `Raster::MAX_BYTES`,
16 MiB, which is over 100 m of stock on a 128-dot head at 180 dpi;
`Raster::blank` refuses a longer one, with `RasterTooLong`, before it reserves
anything.

A `Label` is a row of elements along the stock: `Text`, `Qr` codes and gaps.
`compose` lays them out left to right for one `Media` and returns a raster
exactly as long as they are. There are no margins and no space between
elements; a gap is the only blank a label has beyond its text's own advances
and a code's quiet zone.

```rust
use wslib_label::{Align, ComposeError, Label, Media, Text, TextHeight, compose};

fn main() -> Result<(), ComposeError> {
    let media = Media::new(52, 180);
    let label = Label::new()
        .text(Text::new("0D4470", TextHeight::Fill))
        .gap(12)
        .text(Text::new("rev C", TextHeight::Capitals(20)).aligned(Align::Bottom));

    let raster = compose(&label, media)?;
    assert_eq!(raster.height(), 52);
    Ok(())
}
```

## Text

`TextHeight::Fill` is the largest size at which the text's own ink fits the
media's printable dots, so a row of capitals and digits spans them from the
first to the last. The size is never more than four times the printable dots:
text whose ink is under a quarter of that size tall, a lone hyphen or full
stop, cannot fill the stock and is refused with `ComposeError::FillTooLarge`.
`TextHeight::Capitals(dots)` is the size at which the font's capital letters
are `dots` tall, so two labels with the same value match whatever their text.

A text's `Align`, `Top`, `Centre` or `Bottom`, places a box across the stock,
with the odd dot below when it is centred. For `Fill` the box is the text's
own ink. For `Capitals` it is the font's capital box, from the baseline up to
the capital height. A text whose ink would leave the stock there, by a
descender at `Bottom`, an accent at `Top`, or the row by which a round letter
overshoots the box, is moved the fewest rows that keep its ink on the stock.
Texts with the same value and alignment share a baseline whenever none of
them had to move. Text is refused with `ComposeError::TextTooTall` only when
its ink is taller than the printable dots.

Along the stock a text takes its glyphs' advances, widened to its ink where a
glyph reaches past them. Each glyph is placed on a whole dot and a dot is
marked where the glyph covers half of it or more. Text is kerned from the
font's own pair table.

`compose` refuses what it cannot draw as described, with a `ComposeError`:
media with no printable dots, a label of no length (no element, or only
elements that take none, such as a gap of 0), a character that cannot be drawn
in a row (`Undrawable`: one the font has no glyph for, a control character, a
line break, a soft hyphen or a combining mark such as U+0301; a precomposed
"é" is drawn), text whose ink is taller than the printable dots, text with no
ink at the size that fits, or too slight an ink, asked to fill the stock, and
a label, a row of text or a single glyph larger than a raster can be. A glyph
that large is refused before it is drawn. Nothing is substituted, shrunk or
clipped. A label of gaps alone is not refused: it composes to a blank raster
of their length.

## QR codes

`Qr` is a QR code of any bytes, at one of the four `ErrorCorrection` levels
(`Medium` unless set), in the smallest version that holds the data at that
level.

```rust
use wslib_label::{ComposeError, ErrorCorrection, Label, Media, Qr, compose};

fn main() -> Result<(), ComposeError> {
    let media = Media::new(52, 180);
    let qr = Qr::new("0D4470")
        .with_correction(ErrorCorrection::Quartile)
        .with_min_module_dots(2)
        .with_quiet_zone(2);

    let raster = compose(&Label::new().qr(qr), media)?;
    assert_eq!(raster.length(), 50);
    Ok(())
}
```

The code and its quiet zone are a square of `modules + 2 × quiet_zone`
modules. Every module is the largest whole number of dots at which that square
fits the media's printable dots. The square is centred across the stock, the
odd dot below, and along the stock the element is exactly the square.

Two limits belong to the caller, and `compose` never relaxes either:

- `min_module_dots`, the smallest module the code may be drawn with, 2 unless
  set. It is in dots of the printer's own resolution, so the same value is a
  smaller module on a finer head; the default was only measured at 180 dpi.
- `quiet_zone`, the blank modules on every side, 4 unless set, which is what
  the QR standard asks for.

A code that does not fit at its smallest module is refused with
`ComposeError::CodeTooSmall`, which carries the dots it needs and the dots
that are printable. The error correction is never lowered to make it fit.
Data too long for any version at its level, a code with no data and a
smallest module of 0 dots are refused too. Data refused for any other reason
is `ComposeError::CodeNotEncoded`, with the encoder's error as its source.

Measured on 9 mm tape at 180 dpi, which has 52 printable dots: a version 1
code with 2-dot modules and a quiet zone of 2 modules, 50 dots square, scans
with a phone camera. The standard quiet zone of 4 modules leaves room for
1-dot modules only on that tape, and 1-dot modules are untested. This is one
measurement, not a guarantee for other printers, tapes or readers.

`Qr::new`'s defaults, a smallest module of 2 dots and a quiet zone of 4
modules, do not compose on 9 mm tape's 52 dots: the smallest code, version 1,
is 21 modules, so it needs (21 + 2 × 4) × 2 = 58 dots and is refused with
`CodeTooSmall`. `compose` takes any quiet zone, 0 included. With 2-dot modules
on 52 dots, a version 1 code composes with a quiet zone of at most 2,
(21 + 2 × 2) × 2 = 50 dots, and a version 2 code, 25 modules, only with a
quiet zone of 0, (25 + 2 × 0) × 2 = 50 dots; no larger version composes. Only
a version 1 code with a quiet zone of 2 has been seen to scan.

## Font

Text is set in Atkinson Hyperlegible Bold, whose zero is slashed. The font is
copyright 2020 Braille Institute of America, Inc. and is licensed under the
SIL Open Font License, Version 1.1; `fonts/OFL.txt` is the licence. The rest
of the crate is MIT, so the crate's licence is `MIT AND OFL-1.1`.

## Printer

`Printer` is a label printer of any make, head or transport. It reports the
`Media` it holds now, prints a `Raster` with a `Cut`, and ejects whatever
label is waiting. Its methods are futures that are `Send` and name no runtime.
A `&mut` borrow of a printer is a `Printer` too, so code that takes one by
value can be lent one.

```rust
use wslib_label::{Cut, Label, Phase, Printed, Printer, Text, TextHeight, compose};

async fn print_two<P: Printer>(printer: &mut P) -> Result<(), Box<dyn std::error::Error>> {
    let media = printer.media().await?;
    let first = compose(&Label::new().text(Text::new("0D4470", TextHeight::Fill)), media)?;
    let second = compose(&Label::new().text(Text::new("0D4471", TextHeight::Fill)), media)?;

    let mut progress = |phase: Phase| drop(phase);
    let held = printer.print(&first, Cut::Chain, &mut progress).await?;
    assert_eq!(held, Printed::Held);
    let cut = printer.print(&second, Cut::Each, &mut progress).await?;
    assert_eq!(cut, Printed::Cut);
    Ok(())
}
```

Progress is a `Phase` (`Sending`, `Printing`, `Done`) given to a sink the
caller supplies and may ignore. A consumer that wants a stream sends each
phase into a channel of its own from the sink.

A raster composed for media of other printable dots or resolution than the
printer holds now is refused before anything is sent, so a label is composed
again after the stock is changed. The width takes no part in that: a raster
composed for `Media::new(52, 180)` prints on a printer that reports 9 mm tape
of 52 dots at 180 dpi. `Media::same_dots` is that comparison, for a printer of
any make to refuse with; `==` compares the width too.

`Cut` decides what becomes of the label:

- `Cut::Each` delivers the label: `Printed::Cut`.
- `Cut::Chain` may leave the label inside the printer: `Printed::Held`. It
  is delivered by the next print, or by `eject`. A printer that cannot chain
  refuses with its own error.

`eject` delivers whatever label the printer holds. What each of these costs in
stock is the printer's own, and its implementation documents it.

A printer's error is its own type, and says in full what went wrong. It also
answers `Failure::kind`, a `FailureKind` that code written against any
`Printer` can act on:

- `Unavailable`: the printer is absent, asleep, unplugged or turned off. A
  retry is safe only on `JobSent::No`.
- `MediaMismatch`: its stock differs from the raster's; compose again for
  `media()`.
- `NeedsAttention`: a person must act at the printer: load stock, clear a
  fault, or change its mode.
- `Busy`: it is still at an earlier job, or is held by another user of it;
  try again.
- `Unsupported`: it cannot do what was asked, such as chain.
- `Other`: anything else.

The error answers `Failure::job` too, a `JobSent`: `No` only where no byte
of the job, the print or the eject, was handed to the printer, and `Maybe`
otherwise. A retry is safe only on `JobSent::No`. After `Maybe` the label may
already be printed, and a retry prints it again; an eject retried may feed a
blank label. Code generic over a printer reaches both answers through its
error type's `Failure` bound, `P::Error: Failure`, which `Printer` requires.

### Session

`Session` keeps what a printer holds across a run of chained labels, as a
`Held`: `Nothing`, `Label` or `Unknown`. A new session is `Unknown`, since a
label chained before it cannot be seen.

```rust
use wslib_label::{Cut, Held, Printer, Raster, Session};

async fn print_run<P: Printer>(printer: P, rasters: &[Raster]) -> (Held, Result<(), P::Error>) {
    let mut session = Session::new(printer);
    let mut outcome = Ok(());
    for raster in rasters {
        if let Err(error) = session.print(raster, Cut::Chain, &mut |_| {}).await {
            outcome = Err(error);
            break;
        }
    }
    let finished = session.finish(&mut |_| {}).await;
    (session.held(), outcome.and(finished.map(drop)))
}
```

The run stops at its first error and still ejects a label known to wait, and
answers the first error with what is held at the end: `Nothing` once the last
label left; `Label` where that eject failed with `JobSent::No` and a kind
other than `NeedsAttention` or `MediaMismatch`; and `Unknown` where any other
error left the session unsure, or nothing was printed. With `Label` or
`Unknown` a label may wait inside that `finish` did not eject: a person looks,
or the caller ejects.

`print` and `eject` call the printer's own and keep what follows: a label
`Printed::Held` is `Label`, a label `Printed::Cut` or an eject is `Nothing`,
an error whose `Failure::job` is `JobSent::Maybe` makes it `Unknown`, and so
does one whose kind is `NeedsAttention` or `MediaMismatch`, since a person may
then change the stock and a held label goes with it. Any other error, its job
`JobSent::No`, leaves the state as it was. A `print`, `eject` or `finish`
whose future is dropped after it has started, and before it completes, leaves
`Unknown`, since the job may already have gone out. `finish` ejects only a
`Label`, and says whether it did. An eject with nothing waiting costs stock,
two 25 mm pieces on a PT-P700, so a printer in `Unknown` is left to the
caller, who reads `held()` and calls `eject` or not. `media()` asks the
printer for its media: an answer changes nothing held, an error changes it as
an error from `print` does, and a query dropped after it has started changes
nothing, since it sends no job. `into_printer()` ends the session. The session
lends its printer for nothing else, since a print or an eject it did not see
would make `held()` wrong. A session names no runtime, never sleeps and
retries nothing, and its futures are `Send` when the printer is.

## Serde

The `serde` feature derives `Serialize` and `Deserialize` for `Media`, `Cut`,
`Printed`, `Phase`, `FailureKind`, `JobSent` and `Held`. A variant is written
in snake case, such as `"media_mismatch"`. `Media` is its three fields, with
`width_mm` `null` where the width is not known, and a missing `width_mm` is
read as not known. The feature brings in `serde` with its default features
off.

## P-touch

`ptouch` is the Brother P-touch raster protocol, sans-io: the status request,
the status record a printer answers with, the job that prints a raster, the
eject, and the `Conversation` that carries one of them through. Nothing
outside `ptouch` knows a head's size or resolution.

```rust
use wslib_label::ptouch::{self, JobOptions, PT_P700, STATUS_LENGTH, Status};
use wslib_label::{Cut, Label, Text, TextHeight, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut record = [0; STATUS_LENGTH];
    record[..3].copy_from_slice(&[0x80, 0x20, 0x42]);
    record[10] = 9;
    record[11] = 0x01;

    let status = Status::parse(&record)?;
    assert!(status.faults.is_empty());
    let media = status.media(PT_P700)?;

    let label = Label::new().text(Text::new("0D4470", TextHeight::Fill));
    let raster = compose(&label, media)?;

    let mut bytes = ptouch::status_request();
    bytes.extend(ptouch::job(&raster, PT_P700, JobOptions::new(Cut::Each))?);
    Ok(())
}
```

A record read from the printer goes to `Status::parse`; its `media` is the
stock to compose the label for, with the tape's width. `tape_media` gives the
same media for a tape width and a head without a printer:
`tape_media(9, PT_P700)` is 52 dots at 180 dpi, 9 mm wide. It is `None` for a
width with no known printable height at the head's resolution, or one too tall
for the head. Only the 9 mm row is confirmed against a printer; the others are
unconfirmed. The printer takes `status_request()` first, then `job` or
`eject`. A job puts the printer in raster mode with auto cut, says whether the
label is cut at its end or chained, and feeds a margin of
`DEFAULT_MARGIN_DOTS`, 14 dots, at each end of the raster unless
`JobOptions::with_margin_dots` sets another. An eject is a job of one blank
line, cut at its end; a printer ignores a job with no line.

### Conversation

`Conversation` is one exchange with a printer as a state machine with no
transport and no clock. `Conversation::status`, `print` and `eject` each start
one. The transport calls `step` with the time elapsed, does what the `Step`
says (send bytes, report a `Phase`, wait for bytes until a deadline, or
finish), and hands every transfer it reads to `received`.

Every conversation asks for the printer's status first, and a print or an
eject sends no job to a printer whose reply says, in this order:

1. it holds no tape, by a width of 0, a media type of none or the no-media
   fault: `ConversationError::NoTape`;
2. it holds tape it reports as incompatible: `IncompatibleTape`; or a tape
   of unknown width: `UnknownTape`;
3. it reports any other fault: `NotReady`;
4. it is still printing an earlier job, by a reply in the printing phase or
   by a phase change to printing before the reply with no completion or
   ready record after it: `StillPrinting`, and a consumer tries again once
   that job has finished;
5. it holds media of other printable dots or resolution than the raster was
   composed for: `MediaChanged`.

Once the job is sent, an error record, any fault bit on any record, or a
turned-off record ends the conversation as `Faulted` or `TurnedOff`, and that
holds after the printer has reported printing completed, on the record that
reports it ready included. A head that cools is waited for. Completion counts
only after the printer has reported that this job is printing. Once printing
has completed the label exists, so silence is success: a cooling notice then
only lengthens the wait for ready, and the conversation finishes when that
wait ends.

The limits are constants: `STATUS_REPLY_LIMIT`, 3 s, for the status reply; for
a job `JOB_FIXED_LIMIT`, 20 s, plus `JOB_PER_DOT_LIMIT`, 25 ms, for each dot
it feeds, the raster's length and the margin at each end; `COOLING_LIMIT`,
120 s, while the head cools, which only ever moves a deadline later; and
`READY_LIMIT`, 1 s, for the printer to report ready once printing completed,
after which the job is finished whether it has or not. Silence past any other
limit is `ConversationError::TimedOut`, which carries the limit. A send that
is abandoned at its deadline is followed by one wait of `UNREAD_LIMIT`,
100 ms, so a fault record the printer sent while it took no bytes is the
outcome and not a timeout. Only a fault, an error record or a turned-off
record counts in that wait; anything else, a cooling notice included, leaves
the timeout to stand.

A conversation's error answers `JobSent::No` until the job's `Send` step has
been returned, and `JobSent::Maybe` from then on. `TurnedOff`, `Malformed` and
`TimedOut` can arise on either side of it and carry the answer; the refusals
above are always `No`, and `Faulted` is always `Maybe`.
`Conversation::job_sent` gives the same answer at any point, so a transport
can answer its own transfer errors with it.

A record belongs to the job only once the job's `Send` step has been
returned. Records before that, behind the reply in the same transfer
included, are an earlier operation's: they fail nothing, and a phase change
to printing among them answers `StillPrinting` with the job unsent.

### Measured on a PT-P700

Measured on one PT-P700 with 9 mm laminated tape, at 180 dpi:

- 9 mm tape has 52 printable dots, 38 dots in from the edge of the 128-dot
  head.
- A label is 2 mm longer than its raster at each end, the default margin.
- One head-to-cutter length, 25 mm of tape, is lost whenever a label leaves
  the printer with none printing behind it. The printer cuts it off as a
  blank piece ahead of the next label.
- A run of labels chained with the last one cut loses 25 mm in all. A run
  chained and then ejected loses 50 mm. A run with every label cut loses
  25 mm for each label.
- A chained label stays inside the printer, where it cannot be seen and the
  status does not report it. The blank 25 mm behind a cut label waits there
  unseen too.
- An eject is a blank label about 25 mm long, the printer's shortest. With no
  label waiting it costs two 25 mm pieces.
- The status reply arrives within a few milliseconds. A raster 194 dots long
  took 4.4 s chained and 7.2 s cut, and an eject took 6.7 s. The printer
  reports no separate feed or cut.
- The records seen were the status reply of a ready printer, the phase
  change to printing, printing completed and the phase change to ready.

Not measured, and never seen from a printer:

- The printable dots of 3.5, 6, 12, 18 and 24 mm tape, which are
  unconfirmed.
- The meaning of each fault bit, the cooling notifications, the error and
  turned-off records, and a status reply in the printing phase. They are
  from the manufacturer's command reference.
- A media type other than laminated.
- The cooling limit, which is a guess.
- Any fault, a send the printer stops taking, a print abandoned part-way, or
  a job sent while an earlier one prints.
- What a printer answers to a status request while it prints.
- This crate finding a printer again after it slept. The printer leaving USB
  when idle and returning at another address was seen; an operation across
  that has not been exercised.
- Editor Lite mode, which has not been exercised.
- macOS, on which nothing has been run.

### USB

The `transport` feature adds `ptouch::usb`, on Linux and macOS; macOS is
untested. On any other target the feature compiles to nothing, and Windows is
not supported. It brings in `nusb` and tokio's timer, and its operations need
a tokio runtime with the timer running.

```rust,ignore
use wslib_label::ptouch::usb::{self, UsbPrinter};
use wslib_label::{Cut, Label, Printer, Text, TextHeight, compose};

async fn print() -> Result<(), Box<dyn std::error::Error>> {
    let found = usb::printers()?;
    let mut printer = UsbPrinter::new(found[0].serial.as_str());
    let media = printer.media().await?;
    let label = Label::new().text(Text::new("0D4470", TextHeight::Fill));
    let raster = compose(&label, media)?;
    printer.print(&raster, Cut::Each, &mut |_| {}).await?;
    Ok(())
}
```

`usb::printers()` lists the P-touch printers plugged in now, each with its
serial number, its product id and whether it is in Editor Lite mode. The one
model known is the PT-P700, `04f9:2061`.

`UsbPrinter` is made from a serial number and holds no device between calls.
Every operation finds the printer by its serial number, claims its interface,
reads records until none has arrived for 50 ms, gives them to the
`Conversation`, runs it, and releases the interface. It starts no read once
one second has passed: the limit is checked between reads, so the drain can
end one 50 ms quiet period past it, and 5 ms more where the printer answered a
read with no bytes. Those leftovers fail nothing, malformed ones included; a
phase change to printing among them with no completion after it answers
`StillPrinting`. A record still to come from an abandoned job is not read by
that, and the conversation ignores it or answers `StillPrinting`. It is a
`Printer`, and `status()` gives the whole `Status` for a consumer that wants
the tape's colour and the like.

- **Stock.** `Cut::Each` cuts the label off, and a head-to-cutter length of
  tape is lost behind it. `Cut::Chain` holds the label inside the printer,
  with no tape lost before the next label. `eject` is a blank label of the
  printer's shortest length, cut off, with a head-to-cutter length lost
  behind it. The lengths are under "Measured on a PT-P700".
- **Dropping an operation.** A dropped future leaves a job the printer has
  accepted running, and releases the interface only when its transfers end.
  The next call may answer `PrintError::Busy` or `StillPrinting`.
- **A send the printer stops taking.** A send that fails with anything but
  its own deadline is `PrintError::Transfer`. At the deadline the send is
  cancelled, and the conversation reads once more before it times out. A
  cancelled send the printer does not give up within 500 ms ends the
  operation as `PrintError::TransferStuck`, whose kind is `Unavailable`, and
  nothing more is sent. `Transfer` and `TransferStuck` carry the
  conversation's `JobSent` at the time: `No` before the job's send, `Maybe`
  from it on. Every other `PrintError` but `Printer`, which answers as its
  conversation's error does, arises before anything is sent and is `No`.
- **Sleep.** The PT-P700 powers itself off when idle, leaves USB, and comes
  back at a new address with the same serial number. An operation on a
  sleeping printer is `PrintError::NotFound`; wake the printer and try again.
- **Editor Lite.** In its Editor Lite mode the PT-P700 is expected to
  enumerate as `04f9:2064` and not to print: `PrintError::EditorLite`. The
  mode has not been exercised.
- **Access on Linux.** The printer's device node must be readable and
  writable by the user. A rule such as this gives it to group `lp`, and the
  user is then a member of `lp`; this crate installs nothing:

  ```text
  SUBSYSTEM=="usb", ATTR{idVendor}=="04f9", ATTR{idProduct}=="2061", GROUP="lp", MODE="0660"
  ```

  A user the node refuses gets `PrintError::AccessRefused`, with the
  operating system's error as its source.
- **The kernel's driver on Linux.** `usblp` binds the printer. Each operation
  detaches it and claims the interface in one step, and it is bound again when
  the interface is released. A libusb-style detach followed by a claim leaves
  `usblp` unbound.

`examples/print.rs` prints one label and writes each phase and the outcome:

```text
cargo run -p wslib-label --features transport --example print -- <serial> <text> [--chain] [--eject] [--qr <data>]
```

With no serial and text it lists the printers plugged in.
