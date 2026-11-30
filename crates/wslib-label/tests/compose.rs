use wslib_label::{Align, ComposeError, Element, Label, Media, Raster, Text, TextHeight, compose};

const DOTS_PER_INCH: u16 = 180;
const NINE_MM: Media = media(52);
const TWELVE_MM: Media = media(76);
const SERIAL: &str = "0D4470";
const GOLDEN_TEXT: &str = "O0 0D4470";
const GOLDEN_NINE_MM: &str = include_str!("data/o0-0d4470-52.txt");
const GOLDEN_TWELVE_MM: &str = include_str!("data/o0-0d4470-76.txt");
const CAPITALS: u16 = 20;
const GAP: usize = 7;
const SLASH_DOTS: usize = 100;
const TWENTY_FOUR_MM: Media = media(128);
const UNITS_PER_EM: usize = 1000;
const CAPITAL_UNITS: usize = 668;
const AV_KERN_UNITS: usize = 89;
const ODD_SPARE_CAPITALS: u16 = 21;
const ROUND_CAPITALS: u16 = 30;
const FILL_HEIGHTS: [u16; 5] = [1, 2, 3, 8, 52];
const SPANNED_FROM: u16 = 8;
const TWENTY_FOUR_MM_COLUMN_BYTES: usize = 16;
const SAMPLE_SPACES: usize = 100;
const FINEST_HEIGHTS: [u16; 3] = [1, 2, 3];
const FAINT: [&str; 3] = ["-.", "::", "^_"];
const NINE_MM_COLUMN_BYTES: usize = 7;
const WIDEST: Media = media(50_000);
const SLIGHT: [&str; 2] = ["-", "."];

const fn media(printable_dots: u16) -> Media {
    Media::new(printable_dots, DOTS_PER_INCH)
}

fn text(content: &str, height: TextHeight) -> Label {
    Label::new().text(Text::new(content, height))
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

fn ink(raster: &Raster) -> Vec<(usize, u16)> {
    (0..raster.length())
        .flat_map(|along| (0..raster.height()).map(move |across| (along, across)))
        .filter(|(along, across)| raster.get(*along, *across) == Some(true))
        .collect()
}

fn ink_rows(raster: &Raster) -> (u16, u16) {
    let rows: Vec<u16> = ink(raster).into_iter().map(|(_, across)| across).collect();
    (*rows.iter().min().unwrap(), *rows.iter().max().unwrap())
}

fn ink_columns(raster: &Raster) -> (usize, usize) {
    let columns: Vec<usize> = ink(raster).into_iter().map(|(along, _)| along).collect();
    (
        *columns.iter().min().unwrap(),
        *columns.iter().max().unwrap(),
    )
}

fn ink_height(raster: &Raster) -> u16 {
    let (top, bottom) = ink_rows(raster);
    bottom - top + 1
}

fn tallest_stroke(raster: &Raster) -> usize {
    (0..raster.length())
        .map(|along| {
            let column: Vec<bool> = raster.column(along).unwrap().collect();
            column
                .split(|dot| !dot)
                .map(<[bool]>::len)
                .max()
                .unwrap_or(0)
        })
        .max()
        .unwrap_or(0)
}

fn columns(raster: &Raster, from: usize, to: usize) -> Vec<Vec<bool>> {
    (from..to)
        .map(|along| raster.column(along).unwrap().collect())
        .collect()
}

fn assert_golden(media: Media, golden: &str) {
    let raster = compose(&text(GOLDEN_TEXT, TextHeight::Fill), media).unwrap();
    let drawn = picture(&raster);
    assert!(drawn == golden, "composed:\n{drawn}\nexpected:\n{golden}");
}

#[test]
fn fill_spans_the_printable_dots() {
    for media in [NINE_MM, TWELVE_MM] {
        let raster = compose(&text(SERIAL, TextHeight::Fill), media).unwrap();
        assert_eq!(raster.media(), media);
        assert_eq!(raster.height(), media.printable_dots);
        let (top, bottom) = ink_rows(&raster);
        assert!(top <= 1, "ink starts at row {top}");
        assert!(
            bottom + 2 >= media.printable_dots,
            "ink ends at row {bottom}"
        );
        let (left, right) = ink_columns(&raster);
        assert!(left < right && right < raster.length());
    }
}

#[test]
fn fill_is_the_largest_size_that_fits() {
    for printable_dots in [1, 2, 24, 32, 52, 76, 120, 128] {
        let raster = compose(&text(SERIAL, TextHeight::Fill), media(printable_dots)).unwrap();
        assert_eq!(ink_height(&raster), printable_dots);
    }
}

#[test]
fn a_zero_is_slashed_and_a_capital_o_is_not() {
    let zero = compose(&text("0", TextHeight::Fill), NINE_MM).unwrap();
    let oh = compose(&text("O", TextHeight::Fill), NINE_MM).unwrap();
    let length = zero.length().max(oh.length());
    let differing = (0..length)
        .flat_map(|along| (0..NINE_MM.printable_dots).map(move |across| (along, across)))
        .filter(|(along, across)| {
            zero.get(*along, *across).unwrap_or(false) != oh.get(*along, *across).unwrap_or(false)
        })
        .count();
    assert!(differing >= SLASH_DOTS, "{differing} dots differ");

    let centre = |raster: &Raster| {
        let (left, right) = ink_columns(raster);
        let (top, bottom) = ink_rows(raster);
        raster.get((left + right) / 2, (top + bottom) / 2)
    };
    assert_eq!(centre(&zero), Some(true));
    assert_eq!(centre(&oh), Some(false));
}

#[test]
fn capitals_are_as_tall_as_asked() {
    for dots in [5, 7, 16, 24, 33, 52, 76] {
        let raster = compose(&text("H", TextHeight::Capitals(dots)), TWELVE_MM).unwrap();
        assert_eq!(ink_height(&raster), dots);
    }
}

#[test]
fn capitals_match_whatever_the_text() {
    for dots in [16, 24, 33, 48] {
        let height = TextHeight::Capitals(dots);
        let capital = compose(&text("H", height), TWELVE_MM).unwrap();
        let serial = compose(&text(SERIAL, height), TWELVE_MM).unwrap();
        assert_eq!(tallest_stroke(&capital), usize::from(dots));
        assert_eq!(tallest_stroke(&serial), usize::from(dots));
    }
}

#[test]
fn text_sits_where_it_is_aligned() {
    let aligned = |align| {
        let text = Text::new("H", TextHeight::Capitals(CAPITALS)).aligned(align);
        ink_rows(&compose(&Label::new().text(text), TWELVE_MM).unwrap())
    };
    let last = TWELVE_MM.printable_dots - 1;
    let spare = TWELVE_MM.printable_dots - CAPITALS;
    assert_eq!(aligned(Align::Top), (0, CAPITALS - 1));
    assert_eq!(
        aligned(Align::Centre),
        (spare / 2, spare / 2 + CAPITALS - 1)
    );
    assert_eq!(aligned(Align::Bottom), (last + 1 - CAPITALS, last));
}

#[test]
fn centred_text_with_an_odd_spare_has_the_odd_dot_below() {
    let text = Text::new("H", TextHeight::Capitals(ODD_SPARE_CAPITALS)).aligned(Align::Centre);
    let (top, bottom) = ink_rows(&compose(&Label::new().text(text), TWELVE_MM).unwrap());
    let above = top;
    let below = TWELVE_MM.printable_dots - 1 - bottom;
    assert_eq!(bottom - top + 1, ODD_SPARE_CAPITALS);
    assert_eq!(below, above + 1);
}

#[test]
fn capitals_share_a_baseline_whatever_their_letters() {
    for align in [Align::Top, Align::Centre] {
        let rows = |content: &str| {
            let text = Text::new(content, TextHeight::Capitals(CAPITALS)).aligned(align);
            ink_rows(&compose(&Label::new().text(text), TWELVE_MM).unwrap())
        };
        let (capital_top, baseline) = rows("H");
        assert_eq!(rows("0D"), (capital_top, baseline));
        let (top, descent) = rows("Hgyp");
        assert_eq!(top, capital_top);
        assert!(descent > baseline);
        let (top, bottom) = rows("gyp");
        assert!(top > capital_top);
        assert_eq!(bottom, descent);
        assert_eq!(rows("x").1, baseline);
    }
}

#[test]
fn capitals_are_aligned_by_the_capital_box_not_the_ink() {
    let rows = |content: &str, align| {
        let text = Text::new(content, TextHeight::Capitals(CAPITALS)).aligned(align);
        compose(&Label::new().text(text), TWELVE_MM).map(|raster| ink_rows(&raster))
    };
    let last = TWELVE_MM.printable_dots - 1;
    let spare = TWELVE_MM.printable_dots - CAPITALS;

    let (top, bottom) = rows("x", Align::Top).unwrap();
    assert!(top > 0);
    assert_eq!(bottom, CAPITALS - 1);

    let (top, bottom) = rows("x", Align::Centre).unwrap();
    assert!(top > spare / 2);
    assert_eq!(bottom, spare / 2 + CAPITALS - 1);

    let (top, bottom) = rows("x", Align::Bottom).unwrap();
    assert!(top > last + 1 - CAPITALS);
    assert_eq!(bottom, last);
}

#[test]
fn ink_that_would_leave_the_stock_is_moved_just_onto_it() {
    let rows = |content: &str, align| {
        let text = Text::new(content, TextHeight::Capitals(ROUND_CAPITALS)).aligned(align);
        ink_rows(&compose(&Label::new().text(text), NINE_MM).unwrap())
    };
    let last = NINE_MM.printable_dots - 1;
    for content in [SERIAL, "O", "C"] {
        let (top, bottom) = rows(content, Align::Top);
        assert_eq!(top, 0);
        assert!(bottom - top + 1 > ROUND_CAPITALS);
        assert_eq!(rows(content, Align::Bottom).1, last);
    }
    assert_eq!(rows("d", Align::Bottom).1, last);
    assert_eq!(rows("Hg", Align::Bottom).1, last);
    assert_eq!(rows("H", Align::Top), (0, ROUND_CAPITALS - 1));
    assert_eq!(rows("H", Align::Bottom), (last + 1 - ROUND_CAPITALS, last));
}

#[test]
fn ink_taller_than_the_stock_is_refused_wherever_it_is_aligned() {
    let height = TextHeight::Capitals(NINE_MM.printable_dots);
    let centred = compose(&text("Hg", height), TWELVE_MM).unwrap();
    let needed_dots = u32::from(ink_height(&centred));
    assert!(needed_dots > u32::from(NINE_MM.printable_dots));
    for align in [Align::Top, Align::Centre, Align::Bottom] {
        let text = Text::new("Hg", height).aligned(align);
        assert_eq!(
            compose(&Label::new().text(text), NINE_MM),
            Err(ComposeError::TextTooTall {
                needed_dots,
                printable_dots: NINE_MM.printable_dots,
            })
        );
    }
}

#[test]
fn the_readme_label_composes_with_room_to_spare() {
    for capitals in [CAPITALS, ROUND_CAPITALS] {
        let label = text(SERIAL, TextHeight::Fill)
            .gap(GAP)
            .text(Text::new("rev C", TextHeight::Capitals(capitals)).aligned(Align::Bottom));
        assert!(compose(&label, NINE_MM).is_ok());
    }
}

#[test]
fn fill_is_aligned_by_its_ink() {
    for content in [SERIAL, "gyp"] {
        let raster = compose(&text(content, TextHeight::Fill), NINE_MM).unwrap();
        assert_eq!(ink_rows(&raster), (0, NINE_MM.printable_dots - 1));
    }
}

#[test]
fn text_is_centred_unless_aligned() {
    let label = text("H", TextHeight::Capitals(CAPITALS));
    let centred =
        Label::new().text(Text::new("H", TextHeight::Capitals(CAPITALS)).aligned(Align::Centre));
    assert_eq!(Align::default(), Align::Centre);
    assert_eq!(compose(&label, TWELVE_MM), compose(&centred, TWELVE_MM));
}

#[test]
fn a_gap_adds_exactly_its_dots() {
    let alone = compose(&text(SERIAL, TextHeight::Fill), NINE_MM).unwrap();
    let after = compose(&text(SERIAL, TextHeight::Fill).gap(GAP), NINE_MM).unwrap();
    let before = compose(
        &Label::new()
            .gap(GAP)
            .text(Text::new(SERIAL, TextHeight::Fill)),
        NINE_MM,
    )
    .unwrap();
    assert_eq!(after.length(), alone.length() + GAP);
    assert_eq!(before.length(), alone.length() + GAP);
    assert_eq!(
        columns(&after, 0, alone.length()),
        columns(&alone, 0, alone.length())
    );
    assert_eq!(
        columns(&before, GAP, before.length()),
        columns(&alone, 0, alone.length())
    );
    assert!(ink_columns(&before).0 >= GAP);
    assert!(ink_columns(&after).1 < alone.length());
}

#[test]
fn a_gap_alone_is_a_blank_raster() {
    let raster = compose(&Label::new().gap(GAP), NINE_MM).unwrap();
    assert_eq!(raster, Raster::blank(NINE_MM, GAP).unwrap());
}

#[test]
fn texts_in_a_row_do_not_overlap() {
    let first = compose(&text("AV", TextHeight::Fill), NINE_MM).unwrap();
    let second = compose(&text(SERIAL, TextHeight::Capitals(CAPITALS)), NINE_MM).unwrap();
    let both = compose(
        &text("AV", TextHeight::Fill).text(Text::new(SERIAL, TextHeight::Capitals(CAPITALS))),
        NINE_MM,
    )
    .unwrap();
    assert_eq!(both.length(), first.length() + second.length());
    assert_eq!(
        columns(&both, 0, first.length()),
        columns(&first, 0, first.length())
    );
    assert_eq!(
        columns(&both, first.length(), both.length()),
        columns(&second, 0, second.length())
    );
}

#[test]
fn whitespace_advances_and_draws_nothing() {
    let height = TextHeight::Capitals(CAPITALS);
    let space = compose(&text(" ", height), NINE_MM).unwrap();
    assert!(space.length() > 0);
    assert_eq!(space, Raster::blank(NINE_MM, space.length()).unwrap());

    let joined = compose(&text("HH", height), NINE_MM).unwrap();
    let spaced = compose(&text("H H", height), NINE_MM).unwrap();
    assert!(spaced.length().abs_diff(joined.length() + space.length()) <= 1);
    assert_eq!(ink(&spaced).len(), ink(&joined).len());
}

#[test]
fn a_kerned_pair_is_shorter_by_its_scaled_kerning() {
    let capitals = TWELVE_MM.printable_dots;
    let length = |content: &str| {
        compose(
            &text(content, TextHeight::Capitals(capitals)),
            TWENTY_FOUR_MM,
        )
        .unwrap()
        .length()
    };
    let size = usize::from(capitals) * UNITS_PER_EM / CAPITAL_UNITS;
    let kerning = AV_KERN_UNITS * size / UNITS_PER_EM;
    assert!(kerning > 2);
    let apart = length("A") + length("V");
    assert!((apart - length("AV")).abs_diff(kerning) <= 1);
    assert!(length("HH").abs_diff(2 * length("H")) <= 1);
}

#[test]
fn text_smaller_than_its_capitals_fits_where_they_would_not() {
    let height = TextHeight::Capitals(NINE_MM.printable_dots + 1);
    assert!(compose(&text("x", height), NINE_MM).is_ok());
}

#[test]
fn the_golden_label_on_nine_millimetre_tape() {
    assert_golden(NINE_MM, GOLDEN_NINE_MM);
}

#[test]
fn the_golden_label_on_twelve_millimetre_tape() {
    assert_golden(TWELVE_MM, GOLDEN_TWELVE_MM);
}

#[test]
fn a_label_holds_its_elements_in_order() {
    let words = Text::new(SERIAL, TextHeight::Fill).aligned(Align::Top);
    let label = Label::new().gap(GAP).text(words.clone());
    assert_eq!(label.elements(), [Element::Gap(GAP), Element::Text(words)]);
    assert_eq!(Label::new().elements(), []);
}

#[test]
fn a_label_with_nothing_to_print_is_refused() {
    for label in [
        Label::new(),
        Label::new().gap(0),
        text("", TextHeight::Capitals(CAPITALS)),
        text("", TextHeight::Capitals(CAPITALS)).gap(0),
    ] {
        assert_eq!(compose(&label, NINE_MM), Err(ComposeError::Empty));
    }
}

#[test]
fn a_media_with_no_printable_dots_is_refused() {
    for label in [text(SERIAL, TextHeight::Fill), Label::new().gap(GAP)] {
        assert_eq!(
            compose(&label, media(0)),
            Err(ComposeError::NoPrintableDots)
        );
    }
}

#[test]
fn a_character_with_no_glyph_is_refused_by_name() {
    for character in ['中', '\n', '\r', '\t', '\u{7f}', '\u{0}'] {
        let content = format!("0D{character}4470");
        for height in [TextHeight::Fill, TextHeight::Capitals(CAPITALS)] {
            assert_eq!(
                compose(&text(&content, height), NINE_MM),
                Err(ComposeError::Undrawable { character })
            );
        }
    }
}

#[test]
fn a_character_that_would_be_drawn_wrong_is_refused_by_name() {
    for (content, character) in [("Cafe\u{301}", '\u{301}'), ("0D\u{ad}4470", '\u{ad}')] {
        for height in [TextHeight::Fill, TextHeight::Capitals(CAPITALS)] {
            assert_eq!(
                compose(&text(content, height), TWELVE_MM),
                Err(ComposeError::Undrawable { character })
            );
        }
    }
    let height = TextHeight::Capitals(CAPITALS);
    let plain = compose(&text("e", height), TWELVE_MM).unwrap();
    let accented = compose(&text("é", height), TWELVE_MM).unwrap();
    assert!(ink_height(&accented) > ink_height(&plain));
}

#[test]
fn fill_is_never_too_tall_for_the_stock_it_was_fitted_to() {
    for printable_dots in FILL_HEIGHTS {
        for character in ' '..='~' {
            let filled = compose(
                &text(&character.to_string(), TextHeight::Fill),
                media(printable_dots),
            );
            match filled {
                Ok(raster) => {
                    let (top, bottom) = ink_rows(&raster);
                    let blank = printable_dots - (bottom - top + 1);
                    assert_eq!(top, blank / 2, "{character:?} on {printable_dots} dots");
                    assert!(
                        blank == 0 || printable_dots < SPANNED_FROM,
                        "{character:?} on {printable_dots} dots leaves {blank} blank"
                    );
                }
                Err(refused) => assert!(
                    matches!(refused, ComposeError::NoInk | ComposeError::FillTooLarge),
                    "{character:?} on {printable_dots} dots: {refused:?}"
                ),
            }
        }
    }
}

#[test]
fn text_that_draws_nothing_at_the_size_that_fits_cannot_fill() {
    for printable_dots in FINEST_HEIGHTS {
        for content in FAINT {
            let filled = compose(&text(content, TextHeight::Fill), media(printable_dots));
            match filled {
                Ok(raster) => assert!(
                    ink_height(&raster) <= printable_dots,
                    "{content:?} on {printable_dots} dots"
                ),
                Err(refused) => assert_eq!(
                    refused,
                    ComposeError::NoInk,
                    "{content:?} on {printable_dots} dots"
                ),
            }
        }
    }
    for content in FAINT {
        assert_eq!(
            compose(&text(content, TextHeight::Fill), media(1)),
            Err(ComposeError::NoInk)
        );
    }
}

#[test]
fn a_long_run_that_fits_at_its_fill_size_composes() {
    let longest = Raster::MAX_BYTES / TWENTY_FOUR_MM_COLUMN_BYTES;
    let length = |spaces: usize| {
        let content = format!("H{}", " ".repeat(spaces));
        compose(&text(&content, TextHeight::Fill), TWENTY_FOUR_MM).map(|raster| raster.length())
    };
    let space = (length(SAMPLE_SPACES).unwrap() - length(0).unwrap()) / SAMPLE_SPACES;
    let composed = length(longest * 3 / 4 / space).unwrap();
    assert!(composed > longest / 2 && composed <= longest);
    assert_eq!(length(longest * 5 / 4 / space), Err(ComposeError::TooLong));
}

#[test]
fn a_glyph_larger_than_a_raster_is_refused_before_it_is_drawn() {
    let capitals = TextHeight::Capitals(WIDEST.printable_dots);
    for (content, height) in [
        ("H", TextHeight::Fill),
        (SERIAL, TextHeight::Fill),
        ("H", capitals),
    ] {
        assert_eq!(
            compose(&text(content, height), WIDEST),
            Err(ComposeError::TooLong)
        );
    }
}

#[test]
fn capitals_no_dots_tall_are_refused() {
    assert_eq!(
        compose(&text(SERIAL, TextHeight::Capitals(0)), NINE_MM),
        Err(ComposeError::NoHeight)
    );
}

#[test]
fn text_that_draws_nothing_cannot_fill() {
    for content in ["", " ", "   "] {
        assert_eq!(
            compose(&text(content, TextHeight::Fill), NINE_MM),
            Err(ComposeError::NoInk)
        );
    }
}

#[test]
fn text_taller_than_the_printable_dots_is_refused() {
    let printable = NINE_MM.printable_dots;
    assert_eq!(
        compose(&text("H", TextHeight::Capitals(printable)), NINE_MM)
            .map(|raster| ink_height(&raster)),
        Ok(printable)
    );
    assert_eq!(
        compose(&text("H", TextHeight::Capitals(printable + 1)), NINE_MM),
        Err(ComposeError::TextTooTall {
            needed_dots: u32::from(printable) + 1,
            printable_dots: printable,
        })
    );
    assert_eq!(
        compose(&text("H", TextHeight::Capitals(u16::MAX)), NINE_MM),
        Err(ComposeError::TextTooTall {
            needed_dots: u32::from(u16::MAX),
            printable_dots: printable,
        })
    );
}

#[test]
fn a_label_longer_than_a_raster_is_refused() {
    let label = Label::new().gap(usize::MAX).gap(1);
    assert_eq!(compose(&label, NINE_MM), Err(ComposeError::TooLong));
}

#[test]
fn a_label_whose_dots_cannot_be_counted_is_refused() {
    let label = Label::new().gap(usize::MAX / NINE_MM_COLUMN_BYTES + 1);
    assert_eq!(compose(&label, NINE_MM), Err(ComposeError::TooLong));
}

#[test]
fn a_label_is_as_long_as_the_largest_raster_and_no_longer() {
    let longest = Raster::MAX_BYTES / NINE_MM_COLUMN_BYTES;
    let raster = compose(&Label::new().gap(longest), NINE_MM).unwrap();
    assert_eq!(raster.length(), longest);
    for length in [
        longest + 1,
        isize::MAX.unsigned_abs() / NINE_MM_COLUMN_BYTES,
    ] {
        assert_eq!(
            compose(&Label::new().gap(length), NINE_MM),
            Err(ComposeError::TooLong)
        );
    }
}

#[test]
fn slight_text_asked_to_fill_is_refused_whatever_the_media() {
    for media in [NINE_MM, WIDEST] {
        for content in SLIGHT {
            assert_eq!(
                compose(&text(content, TextHeight::Fill), media),
                Err(ComposeError::FillTooLarge)
            );
        }
    }
}

#[test]
fn each_refusal_describes_itself() {
    for (error, message) in [
        (ComposeError::Empty, "the label has no length"),
        (
            ComposeError::NoPrintableDots,
            "the media has no printable dots",
        ),
        (
            ComposeError::Undrawable { character: '\n' },
            "the character '\\n' cannot be drawn",
        ),
        (
            ComposeError::NoHeight,
            "text needs capitals at least one dot tall",
        ),
        (
            ComposeError::NoInk,
            "text that draws nothing cannot fill the stock",
        ),
        (
            ComposeError::FillTooLarge,
            "the text's ink is too slight to fill the stock at any size allowed",
        ),
        (
            ComposeError::TextTooTall {
                needed_dots: 53,
                printable_dots: 52,
            },
            "the text needs 53 dots across the stock and 52 are printable",
        ),
        (
            ComposeError::TooLong,
            "the label is larger than a raster can be",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert!(std::error::Error::source(&error).is_none());
    }
}
