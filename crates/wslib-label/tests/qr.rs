use qrcode::{Color, EcLevel, QrCode};
use wslib_label::{
    ComposeError, Element, ErrorCorrection, Label, Media, Qr, Raster, Text, TextHeight, compose,
};

const DOTS_PER_INCH: u16 = 180;
const NINE_MM: Media = media(52);
const TWELVE_MM: Media = media(76);
const TWENTY_FOUR_MM: Media = media(128);
const ONE_DOT_MEDIA: Media = media(VERSION_THREE_MODULES as u16);
const PAYLOAD: &str = "PT-P700 OK";
const REFERENCE_DATA: &str = "01234567";
const REFERENCE_SYMBOL: &str = include_str!("data/qr-01234567-1m.txt");
const SERIAL: &str = "0D4470";
const GAP: usize = 7;
const VERSION_ONE_MODULES: usize = 21;
const VERSION_TWO_MODULES: usize = 25;
const VERSION_THREE_MODULES: usize = 29;
const LARGEST_MODULES: usize = 177;
const STANDARD_QUIET_ZONE: u8 = 4;
const MEASURED_QUIET_ZONE: u8 = 2;
const VERSION_ONE_MEDIUM_BYTES: usize = 14;
const LUMA_DARK: u8 = 0;
const LUMA_LIGHT: u8 = 255;
const LEVELS: [(ErrorCorrection, EcLevel, usize); 4] = [
    (ErrorCorrection::Low, EcLevel::L, 2953),
    (ErrorCorrection::Medium, EcLevel::M, 2331),
    (ErrorCorrection::Quartile, EcLevel::Q, 1663),
    (ErrorCorrection::High, EcLevel::H, 1273),
];

const fn media(printable_dots: u16) -> Media {
    Media::new(printable_dots, DOTS_PER_INCH)
}

fn bytes(count: usize) -> Vec<u8> {
    vec![b'a'; count]
}

fn code(qr: Qr) -> Label {
    Label::new().qr(qr)
}

fn columns(raster: &Raster, from: usize, to: usize) -> Vec<Vec<bool>> {
    (from..to)
        .map(|along| raster.column(along).unwrap().collect())
        .collect()
}

fn square(
    reference: &QrCode,
    quiet_zone: u8,
    module_dots: usize,
    top: usize,
    height: u16,
) -> Vec<Vec<bool>> {
    let modules = reference.width();
    let quiet = usize::from(quiet_zone);
    let side = modules + 2 * quiet;
    let module = |dot: usize| {
        let module = dot.checked_sub(quiet * module_dots)? / module_dots;
        (module < modules).then_some(module)
    };
    (0..side * module_dots)
        .map(|along| {
            (0..usize::from(height))
                .map(|across| {
                    let position = across
                        .checked_sub(top)
                        .and_then(|down| Some((module(along)?, module(down)?)));
                    position.is_some_and(|position| reference[position] == Color::Dark)
                })
                .collect()
        })
        .collect()
}

fn assert_square(
    raster: &Raster,
    reference: &QrCode,
    quiet_zone: u8,
    module_dots: usize,
    top: usize,
) {
    let expected = square(reference, quiet_zone, module_dots, top, raster.height());
    assert_eq!(raster.length(), expected.len());
    assert!(columns(raster, 0, raster.length()) == expected);
}

fn decode(raster: &Raster) -> Vec<String> {
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(
        raster.length(),
        usize::from(raster.height()),
        |along, across| match raster.get(along, across as u16) {
            Some(true) => LUMA_DARK,
            _ => LUMA_LIGHT,
        },
    );
    image
        .detect_grids()
        .iter()
        .map(|grid| grid.decode().unwrap().1)
        .collect()
}

fn picture(raster: &Raster) -> String {
    (0..raster.height())
        .map(|across| {
            let mut row: String = (0..raster.length())
                .map(|along| match raster.get(along, across) {
                    Some(true) => '#',
                    _ => '.',
                })
                .collect();
            row.push('\n');
            row
        })
        .collect()
}

fn transposed(raster: &Raster) -> Raster {
    let side = raster.height();
    assert_eq!(raster.length(), usize::from(side));
    let mut turned = Raster::blank(raster.media(), raster.length()).unwrap();
    for along in 0..side {
        for across in 0..side {
            let dot = raster.get(usize::from(across), along).unwrap();
            turned.set(usize::from(along), across, dot).unwrap();
        }
    }
    turned
}

#[test]
fn a_code_starts_at_medium_correction_two_dot_modules_and_the_standard_quiet_zone() {
    let qr = Qr::new(PAYLOAD);
    assert_eq!(qr.data, PAYLOAD.as_bytes());
    assert_eq!(qr.correction, ErrorCorrection::Medium);
    assert_eq!(ErrorCorrection::default(), ErrorCorrection::Medium);
    assert_eq!(qr.min_module_dots, 2);
    assert_eq!(qr.quiet_zone, STANDARD_QUIET_ZONE);
    assert_eq!(Qr::new(PAYLOAD.as_bytes()), qr);

    let set = qr
        .with_correction(ErrorCorrection::High)
        .with_min_module_dots(3)
        .with_quiet_zone(MEASURED_QUIET_ZONE);
    assert_eq!(set.correction, ErrorCorrection::High);
    assert_eq!(set.min_module_dots, 3);
    assert_eq!(set.quiet_zone, MEASURED_QUIET_ZONE);
}

#[test]
fn a_label_holds_a_code_in_order() {
    let qr = Qr::new(PAYLOAD);
    let label = Label::new().gap(GAP).qr(qr.clone());
    assert_eq!(label.elements(), [Element::Gap(GAP), Element::Qr(qr)]);
}

#[test]
fn the_measured_code_on_nine_millimetre_tape() {
    let reference = QrCode::new(PAYLOAD).unwrap();
    assert_eq!(reference.width(), VERSION_ONE_MODULES);

    let qr = Qr::new(PAYLOAD).with_quiet_zone(MEASURED_QUIET_ZONE);
    let raster = compose(&code(qr), NINE_MM).unwrap();
    assert_eq!(raster.length(), 50);
    assert_square(&raster, &reference, MEASURED_QUIET_ZONE, 2, 1);

    let rows = |across| (0..raster.length()).any(|along| raster.get(along, across) == Some(true));
    assert!(!rows(0) && !rows(51));
    assert!(!(1..5).any(rows) && rows(5));
    assert!(rows(46) && !(47..51).any(rows));
    let filled = |along: usize| raster.column(along).unwrap().any(|dot| dot);
    assert!(!(0..4).any(filled) && filled(4));
    assert!(filled(45) && !(46..50).any(filled));
}

#[test]
fn the_standard_quiet_zone_needs_one_dot_modules_on_nine_millimetre_tape() {
    assert_eq!(
        compose(&code(Qr::new(PAYLOAD)), NINE_MM),
        Err(ComposeError::CodeTooSmall {
            needed_dots: 58,
            printable_dots: 52,
        })
    );

    let reference = QrCode::new(PAYLOAD).unwrap();
    let raster = compose(&code(Qr::new(PAYLOAD).with_min_module_dots(1)), NINE_MM).unwrap();
    assert_eq!(raster.length(), 29);
    assert_square(&raster, &reference, STANDARD_QUIET_ZONE, 1, 11);
}

#[test]
fn the_standard_quiet_zone_fits_twelve_millimetre_tape_at_two_dots() {
    let reference = QrCode::new(PAYLOAD).unwrap();
    let raster = compose(&code(Qr::new(PAYLOAD)), TWELVE_MM).unwrap();
    assert_eq!(raster.length(), 58);
    assert_square(&raster, &reference, STANDARD_QUIET_ZONE, 2, 9);
}

#[test]
fn modules_are_the_largest_that_fit_not_the_smallest_allowed() {
    let reference = QrCode::new(PAYLOAD).unwrap();
    for minimum in [1, 2, 4] {
        let qr = Qr::new(PAYLOAD).with_min_module_dots(minimum);
        let raster = compose(&code(qr), TWENTY_FOUR_MM).unwrap();
        assert_eq!(raster.length(), 116);
        assert_square(&raster, &reference, STANDARD_QUIET_ZONE, 4, 6);
    }
    assert_eq!(
        compose(
            &code(Qr::new(PAYLOAD).with_min_module_dots(5)),
            TWENTY_FOUR_MM
        ),
        Err(ComposeError::CodeTooSmall {
            needed_dots: 145,
            printable_dots: 128,
        })
    );
}

#[test]
fn a_code_exactly_as_tall_as_the_printable_dots_fits() {
    let side = (VERSION_ONE_MODULES + 2 * usize::from(STANDARD_QUIET_ZONE)) as u16;
    for module_dots in [1, 2, 3] {
        let qr = Qr::new(PAYLOAD).with_min_module_dots(module_dots);
        let fits = media(side * module_dots);
        let short = media(side * module_dots - 1);
        let raster = compose(&code(qr.clone()), fits).unwrap();
        assert_eq!(raster.length(), usize::from(fits.printable_dots));
        assert_eq!(
            compose(&code(qr), short),
            Err(ComposeError::CodeTooSmall {
                needed_dots: u32::from(fits.printable_dots),
                printable_dots: short.printable_dots,
            })
        );
    }
}

#[test]
fn a_code_with_no_quiet_zone_reaches_its_edges() {
    let reference = QrCode::new(PAYLOAD).unwrap();
    let raster = compose(&code(Qr::new(PAYLOAD).with_quiet_zone(0)), NINE_MM).unwrap();
    assert_eq!(raster.length(), 42);
    assert_square(&raster, &reference, 0, 2, 5);
    assert_eq!(raster.get(0, 5), Some(true));
    assert_eq!(raster.get(41, 5), Some(true));
    assert_eq!(raster.get(0, 46), Some(true));
}

#[test]
fn the_version_is_the_smallest_that_holds_the_data() {
    let modules = |count: usize, correction| {
        let qr = Qr::new(bytes(count))
            .with_correction(correction)
            .with_quiet_zone(0)
            .with_min_module_dots(1);
        compose(&code(qr), ONE_DOT_MEDIA).map(|raster| raster.length())
    };
    let medium = ErrorCorrection::Medium;
    assert_eq!(modules(1, medium), Ok(VERSION_ONE_MODULES));
    assert_eq!(
        modules(VERSION_ONE_MEDIUM_BYTES, medium),
        Ok(VERSION_ONE_MODULES)
    );
    assert_eq!(
        modules(VERSION_ONE_MEDIUM_BYTES + 1, medium),
        Ok(VERSION_TWO_MODULES)
    );
    assert_eq!(
        modules(VERSION_ONE_MEDIUM_BYTES, ErrorCorrection::Low),
        Ok(VERSION_ONE_MODULES)
    );
    assert_eq!(
        modules(VERSION_ONE_MEDIUM_BYTES + 1, ErrorCorrection::High),
        Ok(VERSION_THREE_MODULES)
    );
}

#[test]
fn each_correction_level_is_the_one_asked_for() {
    for (correction, level, _) in LEVELS {
        let reference = QrCode::with_error_correction_level(PAYLOAD, level).unwrap();
        let qr = Qr::new(PAYLOAD)
            .with_correction(correction)
            .with_quiet_zone(MEASURED_QUIET_ZONE);
        let raster = compose(&code(qr), NINE_MM).unwrap();
        assert_square(&raster, &reference, MEASURED_QUIET_ZONE, 2, 1);
    }
}

#[test]
fn data_too_long_for_nine_millimetre_tape_is_refused_with_its_height() {
    let qr = Qr::new(bytes(VERSION_ONE_MEDIUM_BYTES + 1)).with_quiet_zone(MEASURED_QUIET_ZONE);
    assert_eq!(
        compose(&code(qr), NINE_MM),
        Err(ComposeError::CodeTooSmall {
            needed_dots: 58,
            printable_dots: 52,
        })
    );
}

#[test]
fn data_too_long_for_any_version_is_refused() {
    let side = LARGEST_MODULES + 2 * usize::from(STANDARD_QUIET_ZONE);
    for (correction, _, capacity) in LEVELS {
        let qr = |count| {
            Qr::new(bytes(count))
                .with_correction(correction)
                .with_min_module_dots(1)
        };
        let largest = compose(&code(qr(capacity)), media(side as u16)).unwrap();
        assert_eq!(largest.length(), side);
        for media in [media(side as u16), NINE_MM] {
            assert_eq!(
                compose(&code(qr(capacity + 1)), media),
                Err(ComposeError::CodeDataTooLong)
            );
        }
    }
}

#[test]
fn a_code_with_no_data_is_refused() {
    for qr in [Qr::new(""), Qr::new(Vec::new()).with_min_module_dots(0)] {
        assert_eq!(compose(&code(qr), NINE_MM), Err(ComposeError::CodeEmpty));
    }
}

#[test]
fn modules_no_dots_wide_are_refused() {
    for media in [NINE_MM, TWENTY_FOUR_MM] {
        assert_eq!(
            compose(&code(Qr::new(PAYLOAD).with_min_module_dots(0)), media),
            Err(ComposeError::CodeNoModuleSize)
        );
    }
}

#[test]
fn a_code_on_media_with_no_printable_dots_is_refused() {
    assert_eq!(
        compose(&code(Qr::new(PAYLOAD)), media(0)),
        Err(ComposeError::NoPrintableDots)
    );
}

#[test]
fn the_largest_limits_are_refused_without_overflow() {
    let qr = Qr::new(PAYLOAD)
        .with_min_module_dots(u16::MAX)
        .with_quiet_zone(u8::MAX);
    let side = (VERSION_ONE_MODULES + 2 * usize::from(u8::MAX)) as u32;
    assert_eq!(
        compose(&code(qr), media(u16::MAX)),
        Err(ComposeError::CodeTooSmall {
            needed_dots: side * u32::from(u16::MAX),
            printable_dots: u16::MAX,
        })
    );
}

#[test]
fn a_composed_code_decodes_to_its_data() {
    let side = (VERSION_ONE_MODULES + 2 * usize::from(STANDARD_QUIET_ZONE)) as u16;
    for module_dots in [1, 2, 3] {
        let qr = Qr::new(PAYLOAD).with_min_module_dots(module_dots);
        let raster = compose(&code(qr), media(side * module_dots)).unwrap();
        assert_eq!(decode(&raster), [PAYLOAD]);
    }

    let measured = Qr::new(PAYLOAD).with_quiet_zone(MEASURED_QUIET_ZONE);
    assert_eq!(
        decode(&compose(&code(measured), NINE_MM).unwrap()),
        [PAYLOAD]
    );

    for (correction, _, _) in LEVELS {
        let content = "https://example.com/unit/0D4470?lot=7";
        let qr = Qr::new(content).with_correction(correction);
        let raster = compose(&code(qr), TWENTY_FOUR_MM).unwrap();
        assert_eq!(decode(&raster), [content]);
    }
}

#[test]
fn the_reference_symbol_is_drawn_upright_and_unmirrored() {
    let qr = Qr::new(REFERENCE_DATA)
        .with_quiet_zone(0)
        .with_min_module_dots(1);
    let raster = compose(&code(qr), media(VERSION_ONE_MODULES as u16)).unwrap();
    assert_eq!(picture(&raster), REFERENCE_SYMBOL);
    assert_ne!(picture(&transposed(&raster)), REFERENCE_SYMBOL);
}

#[test]
fn a_code_in_a_label_decodes_beside_text() {
    let label = Label::new()
        .text(Text::new(SERIAL, TextHeight::Fill))
        .gap(GAP)
        .qr(Qr::new(PAYLOAD));
    assert_eq!(decode(&compose(&label, TWELVE_MM).unwrap()), [PAYLOAD]);
}

#[test]
fn text_a_gap_and_a_code_in_a_row_do_not_overlap() {
    let words = Text::new(SERIAL, TextHeight::Fill);
    let qr = Qr::new(PAYLOAD).with_quiet_zone(MEASURED_QUIET_ZONE);
    let text = compose(&Label::new().text(words.clone()), NINE_MM).unwrap();
    let square = compose(&code(qr.clone()), NINE_MM).unwrap();
    let row = compose(
        &Label::new()
            .text(words.clone())
            .gap(GAP)
            .qr(qr.clone())
            .gap(GAP)
            .text(words),
        NINE_MM,
    )
    .unwrap();

    let code_start = text.length() + GAP;
    let code_end = code_start + square.length();
    let text_start = code_end + GAP;
    assert_eq!(row.length(), 2 * text.length() + 2 * GAP + square.length());
    assert_eq!(
        columns(&row, 0, text.length()),
        columns(&text, 0, text.length())
    );
    assert_eq!(
        columns(&row, text.length(), code_start),
        columns(&Raster::blank(NINE_MM, GAP).unwrap(), 0, GAP)
    );
    assert_eq!(
        columns(&row, code_start, code_end),
        columns(&square, 0, square.length())
    );
    assert_eq!(
        columns(&row, code_end, text_start),
        columns(&Raster::blank(NINE_MM, GAP).unwrap(), 0, GAP)
    );
    assert_eq!(
        columns(&row, text_start, row.length()),
        columns(&text, 0, text.length())
    );
}

#[test]
fn a_code_adds_no_spacing_of_its_own() {
    let qr = Qr::new(PAYLOAD).with_quiet_zone(0);
    let one = compose(&code(qr.clone()), NINE_MM).unwrap();
    let two = compose(&code(qr.clone()).qr(qr), NINE_MM).unwrap();
    assert_eq!(two.length(), 2 * one.length());
    assert_eq!(
        columns(&two, one.length(), two.length()),
        columns(&one, 0, one.length())
    );
}

#[test]
fn a_refused_code_refuses_the_whole_label() {
    let label = Label::new()
        .text(Text::new(SERIAL, TextHeight::Fill))
        .qr(Qr::new(PAYLOAD));
    assert_eq!(
        compose(&label, NINE_MM),
        Err(ComposeError::CodeTooSmall {
            needed_dots: 58,
            printable_dots: 52,
        })
    );
}

#[test]
fn each_code_refusal_describes_itself() {
    for (error, message) in [
        (ComposeError::CodeEmpty, "a code needs data to encode"),
        (
            ComposeError::CodeNoModuleSize,
            "a code needs modules at least one dot wide",
        ),
        (
            ComposeError::CodeDataTooLong,
            "the data is longer than a code holds at its error correction",
        ),
        (
            ComposeError::CodeTooSmall {
                needed_dots: 58,
                printable_dots: 52,
            },
            "the code needs 58 dots across the stock at its smallest module and 52 are printable",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn a_code_refused_for_another_reason_keeps_its_cause() {
    let cause = qrcode::types::QrError::InvalidCharacter;
    let error = ComposeError::CodeNotEncoded(cause);
    assert_eq!(error.to_string(), "the data could not be encoded as a code");
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.downcast_ref(), Some(&cause));
}

#[test]
fn at_two_dots_nine_millimetre_tape_takes_these_quiet_zones() {
    let version_one = PAYLOAD.as_bytes();
    let version_two = vec![b'x'; VERSION_ONE_MEDIUM_BYTES + 1];
    assert_eq!(
        QrCode::new(version_one).unwrap().width(),
        VERSION_ONE_MODULES
    );
    assert_eq!(
        QrCode::new(&version_two).unwrap().width(),
        VERSION_TWO_MODULES
    );
    for (data, fits, refused, needed_dots) in [
        (
            version_one.to_vec(),
            MEASURED_QUIET_ZONE,
            MEASURED_QUIET_ZONE + 1,
            54,
        ),
        (version_two, 0, 1, 54),
    ] {
        let raster = compose(&code(Qr::new(data.clone()).with_quiet_zone(fits)), NINE_MM).unwrap();
        assert_eq!(raster.length(), 50);
        assert_eq!(
            compose(&code(Qr::new(data).with_quiet_zone(refused)), NINE_MM),
            Err(ComposeError::CodeTooSmall {
                needed_dots,
                printable_dots: 52,
            })
        );
    }
}
