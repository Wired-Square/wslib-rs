use wslib_label::{Media, OutOfBounds, Raster, RasterTooLong};

const MEDIA: Media = Media::new(52, 180);
const LENGTH: usize = 194;
const LAST_ALONG: usize = LENGTH - 1;
const LAST_ACROSS: u16 = MEDIA.printable_dots - 1;
const COLUMN_BYTES: usize = 7;

#[test]
fn a_blank_raster_has_its_medias_height_and_no_dots() {
    let raster = Raster::blank(MEDIA, LENGTH).unwrap();
    assert_eq!(raster.media(), MEDIA);
    assert_eq!(raster.length(), LENGTH);
    assert_eq!(raster.height(), MEDIA.printable_dots);
    assert!(!raster.is_empty());
    for along in 0..LENGTH {
        assert_eq!(raster.column(along).unwrap().count(), 52);
        assert!(raster.column(along).unwrap().all(|dot| !dot));
    }
}

#[test]
fn the_corner_dots_round_trip() {
    for (along, across) in [
        (0, 0),
        (0, LAST_ACROSS),
        (LAST_ALONG, 0),
        (LAST_ALONG, LAST_ACROSS),
    ] {
        let mut raster = Raster::blank(MEDIA, LENGTH).unwrap();
        raster.set(along, across, true).unwrap();
        assert_eq!(raster.get(along, across), Some(true));
        let set: Vec<(usize, u16)> = (0..LENGTH)
            .flat_map(|a| (0..MEDIA.printable_dots).map(move |c| (a, c)))
            .filter(|(a, c)| raster.get(*a, *c) == Some(true))
            .collect();
        assert_eq!(set, [(along, across)]);
    }
}

#[test]
fn a_dot_is_cleared_without_touching_its_neighbours() {
    let mut raster = Raster::blank(MEDIA, LENGTH).unwrap();
    for across in 7..=9 {
        raster.set(3, across, true).unwrap();
    }
    raster.set(3, 8, false).unwrap();
    assert_eq!(raster.get(3, 7), Some(true));
    assert_eq!(raster.get(3, 8), Some(false));
    assert_eq!(raster.get(3, 9), Some(true));
}

#[test]
fn a_column_reads_its_dots_from_across_zero() {
    let mut raster = Raster::blank(MEDIA, LENGTH).unwrap();
    raster.set(5, 0, true).unwrap();
    raster.set(5, 9, true).unwrap();
    raster.set(5, LAST_ACROSS, true).unwrap();
    raster.set(6, 1, true).unwrap();
    let column: Vec<bool> = raster.column(5).unwrap().collect();
    let set: Vec<usize> = (0..column.len()).filter(|i| column[*i]).collect();
    assert_eq!(column.len(), 52);
    assert_eq!(set, [0, 9, 51]);
}

#[test]
fn a_position_outside_the_raster_is_refused() {
    let mut raster = Raster::blank(MEDIA, LENGTH).unwrap();
    let before = raster.clone();
    assert_eq!(raster.get(LENGTH, 0), None);
    assert_eq!(raster.get(0, MEDIA.printable_dots), None);
    assert!(raster.column(LENGTH).is_none());
    assert_eq!(
        raster.set(LENGTH, 0, true),
        Err(OutOfBounds {
            along: LENGTH,
            across: 0,
            length: LENGTH,
            height: 52,
        })
    );
    assert_eq!(
        raster.set(0, MEDIA.printable_dots, true),
        Err(OutOfBounds {
            along: 0,
            across: 52,
            length: LENGTH,
            height: 52,
        })
    );
    assert_eq!(raster, before);
}

#[test]
fn a_raster_of_no_length_is_empty() {
    let raster = Raster::blank(MEDIA, 0).unwrap();
    assert!(raster.is_empty());
    assert!(raster.column(0).is_none());
}

#[test]
fn a_raster_that_cannot_be_held_is_refused() {
    let uncountable = usize::MAX / COLUMN_BYTES + 1;
    let unholdable = isize::MAX.unsigned_abs() / (COLUMN_BYTES + 1);
    let longest = Raster::MAX_BYTES / COLUMN_BYTES;
    assert_eq!(Raster::blank(MEDIA, longest).unwrap().length(), longest);
    for length in [longest + 1, uncountable, unholdable, usize::MAX] {
        let refused = Raster::blank(MEDIA, length).unwrap_err();
        assert_eq!(refused, RasterTooLong { length, height: 52 });
        assert_eq!(
            refused.to_string(),
            format!("a raster {length} long and 52 high cannot be held")
        );
    }
}
