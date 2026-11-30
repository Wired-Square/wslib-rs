use wslib_label::ptouch::{
    self, DEFAULT_MARGIN_DOTS, Fault, Head, JobError, JobOptions, MediaType, Notification, PT_P700,
    STATUS_LENGTH, Status, StatusError, StatusPhase, StatusType, eject, status_request, tape_media,
};
use wslib_label::{Cut, Failure, FailureKind, Media, Raster};

const CUT_CAPTURE: &[u8] = include_bytes!("data/pt-p700-cut.bin");
const CHAIN_CAPTURE: &[u8] = include_bytes!("data/pt-p700-chain.bin");
const EJECT_CAPTURE: &[u8] = include_bytes!("data/pt-p700-eject.bin");
const CAPTURE_BYTES: usize = 4005;
const CAPTURE_LENGTH: usize = 194;
const REPLY: &str = "8020423067300000000009010000000000000000000000000105000000000000";
const PREAMBLE: usize = 105;
const CUT_AT_END: u8 = 0x08;
const CHAIN_PRINTING: u8 = 0x00;
const MODES_LENGTH: usize = 19;
const ADVANCED_MODE: usize = 11;
const MARGIN: usize = 15;
const LINE_HEADER: [u8; 4] = [0x47, 0x11, 0x00, 0x0f];
const LINE_BYTES: usize = 16;
const NINE_MM: Media = Media::new(52, 180);
const NINE_MM_MARGIN: usize = 38;

fn modes(advanced: u8, margin: u16) -> [u8; MODES_LENGTH] {
    let [low, high] = margin.to_le_bytes();
    [
        0x1b, 0x69, 0x61, 0x01, 0x1b, 0x69, 0x4d, 0x40, 0x1b, 0x69, 0x4b, advanced, 0x1b, 0x69,
        0x64, low, high, 0x4d, 0x02,
    ]
}

fn job(raster: &Raster, head: Head) -> Result<Vec<u8>, JobError> {
    ptouch::job(raster, head, JobOptions::new(Cut::Each))
}

fn reply() -> [u8; STATUS_LENGTH] {
    let mut record = [0; STATUS_LENGTH];
    for (byte, pair) in record.iter_mut().zip(REPLY.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    record
}

fn reply_with(changes: &[(usize, u8)]) -> Status {
    let mut record = reply();
    for (index, value) in changes {
        record[*index] = *value;
    }
    Status::parse(&record).unwrap()
}

fn lines(job: &[u8]) -> Vec<&[u8]> {
    let (body, end) = job.split_at(job.len() - 1);
    assert_eq!(end, [0x1a]);
    assert_eq!(body[..MODES_LENGTH], modes(CUT_AT_END, DEFAULT_MARGIN_DOTS));
    body[MODES_LENGTH..]
        .chunks(LINE_HEADER.len() + LINE_BYTES)
        .map(|line| {
            assert_eq!(line[..LINE_HEADER.len()], LINE_HEADER);
            &line[LINE_HEADER.len()..]
        })
        .collect()
}

fn bit(line: &[u8], index: usize) -> bool {
    line[index / 8] & (0x80 >> (index % 8)) != 0
}

fn decode(job: &[u8], media: Media, margin: usize) -> Raster {
    let lines = lines(job);
    let mut raster = Raster::blank(media, lines.len()).unwrap();
    for (along, line) in lines.iter().enumerate() {
        for across in 0..media.printable_dots {
            raster
                .set(along, across, bit(line, margin + usize::from(across)))
                .unwrap();
        }
    }
    raster
}

fn set_bits(line: &[u8]) -> Vec<usize> {
    (0..line.len() * 8).filter(|i| bit(line, *i)).collect()
}

fn captured_raster() -> Raster {
    let raster = decode(&CUT_CAPTURE[PREAMBLE..], NINE_MM, NINE_MM_MARGIN);
    assert_eq!(raster.length(), CAPTURE_LENGTH);
    assert!((0..CAPTURE_LENGTH).any(|along| raster.column(along).unwrap().any(|dot| dot)));
    raster
}

fn sent(options: JobOptions) -> Vec<u8> {
    let mut sent = status_request();
    sent.extend(ptouch::job(&captured_raster(), PT_P700, options).unwrap());
    sent
}

#[test]
fn the_status_request_is_the_captures_preamble() {
    let request = status_request();
    assert_eq!(request.len(), PREAMBLE);
    assert!(request[..100].iter().all(|byte| *byte == 0));
    assert_eq!(request[100..], [0x1b, 0x40, 0x1b, 0x69, 0x53]);
    for capture in [CUT_CAPTURE, CHAIN_CAPTURE, EJECT_CAPTURE] {
        assert_eq!(request, capture[..PREAMBLE]);
    }
}

#[test]
fn a_cut_job_for_the_captured_raster_is_the_capture() {
    let sent = sent(JobOptions::new(Cut::Each));
    assert_eq!(sent.len(), CAPTURE_BYTES);
    assert_eq!(sent, CUT_CAPTURE);
}

#[test]
fn a_chained_job_for_the_captured_raster_is_the_capture() {
    let sent = sent(JobOptions::new(Cut::Chain));
    assert_eq!(sent.len(), CAPTURE_BYTES);
    assert_eq!(sent, CHAIN_CAPTURE);
}

#[test]
fn a_cut_job_and_a_chained_job_differ_only_in_the_advanced_mode() {
    let cut = sent(JobOptions::new(Cut::Each));
    let chain = sent(JobOptions::new(Cut::Chain));
    assert_eq!(cut.len(), chain.len());
    let differing: Vec<usize> = (0..cut.len())
        .filter(|index| cut[*index] != chain[*index])
        .collect();
    assert_eq!(differing, [PREAMBLE + ADVANCED_MODE]);
    assert_eq!(cut[PREAMBLE + ADVANCED_MODE], CUT_AT_END);
    assert_eq!(chain[PREAMBLE + ADVANCED_MODE], CHAIN_PRINTING);
}

#[test]
fn an_eject_is_the_capture() {
    let mut sent = status_request();
    sent.extend(eject());
    assert_eq!(sent, EJECT_CAPTURE);
    let body = &sent[PREAMBLE..];
    assert_eq!(body[..MODES_LENGTH], modes(CUT_AT_END, DEFAULT_MARGIN_DOTS));
    assert_eq!(body[MODES_LENGTH..], [0x5a, 0x1a]);
}

#[test]
fn the_default_options_carry_the_default_margin() {
    assert_eq!(DEFAULT_MARGIN_DOTS, 14);
    for cut in [Cut::Each, Cut::Chain] {
        let options = JobOptions::new(cut);
        assert_eq!(options.cut, cut);
        assert_eq!(options.margin_dots, DEFAULT_MARGIN_DOTS);
    }
}

#[test]
fn the_margin_is_sent_low_byte_first() {
    let options = JobOptions::new(Cut::Chain).with_margin_dots(0x0102);
    let job = ptouch::job(&Raster::blank(NINE_MM, 1).unwrap(), PT_P700, options).unwrap();
    assert_eq!(job[..MODES_LENGTH], modes(CHAIN_PRINTING, 0x0102));
    assert_eq!(job[MARGIN..MARGIN + 2], [0x02, 0x01]);
}

#[test]
fn a_narrow_tape_is_centred_on_the_head() {
    let mut raster = Raster::blank(NINE_MM, 3).unwrap();
    raster.set(0, 0, true).unwrap();
    raster.set(1, 51, true).unwrap();
    let job = job(&raster, PT_P700).unwrap();
    let lines = lines(&job);
    assert_eq!(lines.len(), 3);
    assert_eq!(set_bits(lines[0]), [38]);
    assert_eq!(lines[0][4], 0x02);
    assert_eq!(set_bits(lines[1]), [89]);
    assert_eq!(set_bits(lines[2]), []);
}

#[test]
fn a_tape_as_tall_as_the_head_fills_the_line() {
    let media = Media::new(128, 180);
    let mut raster = Raster::blank(media, 1).unwrap();
    raster.set(0, 0, true).unwrap();
    raster.set(0, 127, true).unwrap();
    let job = job(&raster, PT_P700).unwrap();
    assert_eq!(set_bits(lines(&job)[0]), [0, 127]);
}

#[test]
fn the_line_header_follows_the_head() {
    let head = Head::new(560, 360);
    let media = Media::new(560, 360);
    let mut raster = Raster::blank(media, 1).unwrap();
    raster.set(0, 559, true).unwrap();
    let job = job(&raster, head).unwrap();
    assert_eq!(job.len(), MODES_LENGTH + 4 + 70 + 1);
    assert_eq!(job[MODES_LENGTH..MODES_LENGTH + 4], [0x47, 71, 0, 69]);
    assert_eq!(job[job.len() - 2], 0x01);
}

#[test]
fn a_line_longer_than_one_literal_run_is_split() {
    let head = Head::new(1040, 360);
    let media = Media::new(1040, 360);
    let job = job(&Raster::blank(media, 1).unwrap(), head).unwrap();
    let line = &job[MODES_LENGTH..job.len() - 1];
    assert_eq!(line.len(), 3 + 132);
    assert_eq!(line[..4], [0x47, 132, 0, 127]);
    assert_eq!(line[4 + 128], 1);
}

#[test]
fn a_raster_taller_than_the_head_is_refused() {
    let media = Media::new(129, 180);
    assert_eq!(
        job(&Raster::blank(media, 1).unwrap(), PT_P700),
        Err(JobError::TallerThanHead {
            media_dots: 129,
            head_dots: 128,
        })
    );
}

#[test]
fn a_raster_at_another_resolution_is_refused() {
    let media = Media::new(52, 360);
    assert_eq!(
        job(&Raster::blank(media, 1).unwrap(), PT_P700),
        Err(JobError::ResolutionMismatch {
            media_dots_per_inch: 360,
            head_dots_per_inch: 180,
        })
    );
}

#[test]
fn an_empty_raster_is_refused() {
    assert_eq!(
        job(&Raster::blank(NINE_MM, 0).unwrap(), PT_P700),
        Err(JobError::Empty {
            length: 0,
            height: 52,
        })
    );
}

#[test]
fn the_captured_reply_parses() {
    let status = Status::parse(&reply()).unwrap();
    assert!(status.faults.is_empty());
    assert_eq!(status.faults.iter().count(), 0);
    assert_eq!(status.faults.raw(), [0, 0]);
    assert_eq!(status.media_width, 9);
    assert_eq!(status.media_type, MediaType::Laminated);
    assert_eq!(status.status_type, StatusType::Reply);
    assert_eq!(status.phase, StatusPhase::Ready);
    assert_eq!(status.notification, None);
    assert_eq!(status.tape_colour, 1);
    assert_eq!(status.text_colour, 5);
    assert_eq!(status.media(PT_P700), Ok(NINE_MM.with_width_mm(9)));
}

#[test]
fn a_record_with_another_header_is_refused() {
    for (index, value) in [(0, 0x81), (1, 0x21), (2, 0x43)] {
        let mut record = reply();
        record[index] = value;
        let mut header = [0x80, 0x20, 0x42];
        header[index] = value;
        assert_eq!(
            Status::parse(&record),
            Err(StatusError::NotStatus { header })
        );
    }
}

#[test]
fn a_phase_change_to_printing() {
    let status = reply_with(&[(18, 0x06), (19, 0x01)]);
    assert_eq!(status.status_type, StatusType::PhaseChange);
    assert_eq!(status.phase, StatusPhase::Printing);
}

#[test]
fn printing_completed() {
    let status = reply_with(&[(18, 0x01)]);
    assert_eq!(status.status_type, StatusType::PrintingCompleted);
}

#[test]
fn a_phase_change_to_ready() {
    let status = reply_with(&[(18, 0x06), (19, 0x00)]);
    assert_eq!(status.status_type, StatusType::PhaseChange);
    assert_eq!(status.phase, StatusPhase::Ready);
}

#[test]
fn each_status_type() {
    for (code, status_type) in [
        (0x00, StatusType::Reply),
        (0x01, StatusType::PrintingCompleted),
        (0x02, StatusType::ErrorOccurred),
        (0x04, StatusType::TurnedOff),
        (0x05, StatusType::Notification),
        (0x06, StatusType::PhaseChange),
        (0x03, StatusType::Other(0x03)),
        (0x07, StatusType::Other(0x07)),
    ] {
        assert_eq!(reply_with(&[(18, code)]).status_type, status_type);
    }
}

#[test]
fn an_unlisted_phase_is_kept_raw() {
    assert_eq!(reply_with(&[(19, 0x02)]).phase, StatusPhase::Other(0x02));
}

#[test]
fn each_notification() {
    for (code, notification) in [
        (0x03, Some(Notification::CoolingStarted)),
        (0x04, Some(Notification::CoolingFinished)),
        (0x05, Some(Notification::Other(0x05))),
        (0x00, None),
    ] {
        let status = reply_with(&[(18, 0x05), (22, code)]);
        assert_eq!(status.status_type, StatusType::Notification);
        assert_eq!(status.notification, notification);
    }
}

#[test]
fn each_media_type() {
    for (code, media_type) in [
        (0x00, MediaType::NoMedia),
        (0x01, MediaType::Laminated),
        (0x03, MediaType::NonLaminated),
        (0x04, MediaType::Fabric),
        (0x11, MediaType::HeatShrinkTube),
        (0x17, MediaType::HeatShrinkTube),
        (0x13, MediaType::Flexi),
        (0x14, MediaType::FlexibleId),
        (0x15, MediaType::Satin),
        (0xff, MediaType::Incompatible),
        (0x02, MediaType::Other(0x02)),
    ] {
        assert_eq!(reply_with(&[(11, code)]).media_type, media_type);
    }
}

fn assert_fault(index: usize, bit: u8, fault: Fault) {
    let status = reply_with(&[(index, 1 << bit)]);
    assert!(!status.faults.is_empty());
    assert!(status.faults.contains(fault));
    assert_eq!(status.faults.iter().collect::<Vec<_>>(), [fault]);
    let mut raw = [0, 0];
    raw[index - 8] = 1 << bit;
    assert_eq!(status.faults.raw(), raw);
}

#[test]
fn fault_no_media() {
    assert_fault(8, 0, Fault::NoMedia);
}

#[test]
fn fault_cutter_jam() {
    assert_fault(8, 2, Fault::CutterJam);
}

#[test]
fn fault_weak_batteries() {
    assert_fault(8, 3, Fault::WeakBatteries);
}

#[test]
fn fault_high_voltage_adapter() {
    assert_fault(8, 6, Fault::HighVoltageAdapter);
}

#[test]
fn fault_wrong_media() {
    assert_fault(9, 0, Fault::WrongMedia);
}

#[test]
fn fault_cover_open() {
    assert_fault(9, 4, Fault::CoverOpen);
}

#[test]
fn fault_overheating() {
    assert_fault(9, 5, Fault::Overheating);
}

#[test]
fn several_faults_are_all_reported() {
    let status = reply_with(&[(8, 0b0000_0101), (9, 0b0001_0000)]);
    assert_eq!(
        status.faults.iter().collect::<Vec<_>>(),
        [Fault::NoMedia, Fault::CutterJam, Fault::CoverOpen]
    );
    assert!(!status.faults.contains(Fault::Overheating));
}

#[test]
fn an_unlisted_fault_bit_is_kept_raw() {
    let status = reply_with(&[(8, 0b1000_0000), (9, 0b0000_0010)]);
    assert!(!status.faults.is_empty());
    assert_eq!(status.faults.iter().count(), 0);
    assert_eq!(status.faults.raw(), [0b1000_0000, 0b0000_0010]);
}

fn printable_dots(width: u8) -> Result<Media, StatusError> {
    reply_with(&[(10, width)]).media(PT_P700)
}

fn at_180(width_mm: u8, printable_dots: u16) -> Result<Media, StatusError> {
    Ok(Media::new(printable_dots, 180).with_width_mm(width_mm))
}

#[test]
fn tape_3_5_mm() {
    assert_eq!(printable_dots(4), at_180(4, 24));
}

#[test]
fn tape_6_mm() {
    assert_eq!(printable_dots(6), at_180(6, 32));
}

#[test]
fn tape_9_mm() {
    assert_eq!(printable_dots(9), at_180(9, 52));
}

#[test]
fn tape_12_mm() {
    assert_eq!(printable_dots(12), at_180(12, 76));
}

#[test]
fn tape_18_mm() {
    assert_eq!(printable_dots(18), at_180(18, 120));
}

#[test]
fn tape_24_mm() {
    assert_eq!(printable_dots(24), at_180(24, 128));
}

#[test]
fn a_width_of_zero_is_no_tape() {
    assert_eq!(printable_dots(0), Err(StatusError::NoTape));
}

#[test]
fn a_media_type_of_none_is_no_tape() {
    assert_eq!(
        reply_with(&[(11, 0x00)]).media(PT_P700),
        Err(StatusError::NoTape)
    );
}

#[test]
fn the_no_media_fault_is_no_tape_whatever_the_width() {
    assert_eq!(
        reply_with(&[(8, 1 << 0)]).media(PT_P700),
        Err(StatusError::NoTape)
    );
    assert_eq!(
        reply_with(&[(8, 1 << 0), (10, 36)]).media(PT_P700),
        Err(StatusError::NoTape)
    );
}

#[test]
fn a_raster_that_suits_no_head_is_a_media_mismatch() {
    for (error, kind) in [
        (
            JobError::TallerThanHead {
                media_dots: 129,
                head_dots: 128,
            },
            FailureKind::MediaMismatch,
        ),
        (
            JobError::ResolutionMismatch {
                media_dots_per_inch: 360,
                head_dots_per_inch: 180,
            },
            FailureKind::MediaMismatch,
        ),
        (
            JobError::Empty {
                length: 0,
                height: 52,
            },
            FailureKind::Other,
        ),
    ] {
        assert_eq!(error.kind(), kind);
    }
}

#[test]
fn incompatible_tape_is_refused_whatever_its_width() {
    for width in [9, 36] {
        assert_eq!(
            reply_with(&[(11, 0xff), (10, width)]).media(PT_P700),
            Err(StatusError::IncompatibleTape)
        );
    }
    assert_eq!(
        reply_with(&[(11, 0xff), (10, 0)]).media(PT_P700),
        Err(StatusError::NoTape)
    );
}

#[test]
fn a_width_the_table_lacks_is_refused() {
    for width in [1, 3, 5, 36] {
        assert_eq!(
            printable_dots(width),
            Err(StatusError::UnknownTape { width })
        );
    }
}

#[test]
fn a_tape_taller_than_the_head_is_refused() {
    let head = Head::new(120, 180);
    let status = reply_with(&[(10, 24)]);
    assert_eq!(
        status.media(head),
        Err(StatusError::UnknownTape { width: 24 })
    );
    assert_eq!(reply_with(&[(10, 18)]).media(head), at_180(18, 120));
}

#[test]
fn a_head_at_another_resolution_knows_no_tape() {
    let head = Head::new(560, 360);
    assert_eq!(
        reply_with(&[]).media(head),
        Err(StatusError::UnknownTape { width: 9 })
    );
}

#[test]
fn media_made_by_hand_has_no_width() {
    assert_eq!(NINE_MM.width_mm, None);
    assert_eq!(NINE_MM.with_width_mm(9).width_mm, Some(9));
    assert_eq!(
        NINE_MM.with_width_mm(9).printable_dots,
        NINE_MM.printable_dots
    );
    assert_eq!(
        NINE_MM.with_width_mm(9).dots_per_inch,
        NINE_MM.dots_per_inch
    );
}

#[test]
fn a_tape_is_known_without_a_printer() {
    assert_eq!(tape_media(9, PT_P700), Some(NINE_MM.with_width_mm(9)));
    for width in [0, 1, 3, 5, 36] {
        assert_eq!(tape_media(width, PT_P700), None);
    }
    assert_eq!(tape_media(24, Head::new(120, 180)), None);
    assert_eq!(tape_media(9, Head::new(560, 360)), None);
}

#[test]
fn a_tape_is_the_media_a_printer_reporting_it_holds() {
    for width in [4, 6, 9, 12, 18, 24] {
        assert_eq!(printable_dots(width).ok(), tape_media(width, PT_P700));
    }
}
