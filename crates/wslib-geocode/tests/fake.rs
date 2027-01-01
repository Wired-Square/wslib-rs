use std::sync::Arc;

use wslib_geocode::testing::FakeGeocoder;
use wslib_geocode::{Candidate, Error, Geocoder, Precision, Query};

#[tokio::test]
async fn the_fake_answers_as_told_and_records_what_it_was_asked() {
    let fake = FakeGeocoder::new();
    let geocoder: Arc<dyn Geocoder> = Arc::new(fake.clone());
    let query = Query::new("Fremantle").unwrap().with_limit(1).unwrap();
    assert_eq!(geocoder.geocode(&query).await.unwrap(), []);

    let place = |label| Candidate::new(-32.05, 115.74, label, Precision::City).unwrap();
    fake.answer_with(vec![place("first"), place("second")]);
    assert_eq!(geocoder.geocode(&query).await.unwrap(), [place("first")]);

    fake.fail_with(|| Error::Refused { status: 403 });
    for _ in 0..2 {
        assert!(matches!(
            geocoder.geocode(&query).await,
            Err(Error::Refused { status: 403 })
        ));
    }
    assert_eq!(fake.queries(), vec![query; 4]);
    assert!(!geocoder.attribution().text.is_empty());
}
