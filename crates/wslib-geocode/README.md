# wslib-geocode

Turns free-text addresses into coordinates behind one trait, so an app picks
its backend at run time. OpenStreetMap's Nominatim is the first. A fake comes
with the `testing` feature.

> **The public service has a usage policy, and your app must meet it:
> <https://operations.osmfoundation.org/policies/nominatim/>.** Read it before
> you ship; it can change without notice. Without a `base_url` this crate uses
> that service. See [what is left to the app](#the-public-services-policy).

```rust
use wslib_geocode::{Error, Geocoder, Nominatim, Query};

let geocoder: Arc<dyn Geocoder> = Arc::new(
    Nominatim::builder("my-app", env!("CARGO_PKG_VERSION"))
        .base_url(&settings.geocoder_url) // or leave it out for the public service
        .build()?,
);

let query = Query::new(&typed)?.with_language("en-AU")?.with_country("AU")?;
match geocoder.geocode(&query).await {
    Ok(candidates) => { /* let the user pick; show geocoder.attribution() beside them */ }
    Err(Error::TooManyRequests { retry_after }) => { /* say so; don't retry in a loop */ }
    Err(e) => { /* safe to log: it never holds the address */ }
}
```

## The public service's policy

As read on 1 January 2027, for `nominatim.openstreetmap.org`. This crate spaces
one process's requests and names the application; the rest is the app's.

- **At most 1 request a second, summed over all of an application's users.**
  This crate spaces requests only within one process. It can't see your other
  installs, so an app with many users needs a relay or a server of its own.
- A User-Agent that names the application. The builder requires one.
- **No autocomplete.** Look up when the user asks, not as they type.
- Bulk lookups are discouraged, and their results must be cached. This crate
  has no cache.
- **Attribution, visibly displayed**: `attribution()` is the text and its
  link. The data is under the ODbL.
- **No personal or confidential data.** An address can be both. Ask for a
  suburb or town where that is enough.
- **The service can be switched without a software update**, should its
  operators ask. Keep the base URL in a setting you can change from afar.

A Nominatim of your own, or a commercial one, has its own terms.

## What's here

- **`Geocoder`**: `geocode(&query)` and `attribution()`, which needs no
  lookup. It is dyn-compatible, so `Arc<dyn Geocoder>` holds any backend.
- **`Query`**: text (trimmed, not blank, up to 1000 bytes), one language tag,
  one country and a limit of 1 to 40, 5 by default. **The country is a hard
  filter**: a place outside it is never returned. Each is checked when set, so
  no backend sees a bad one.
- **`Candidate`**: latitude and longitude, finite and in range; a label of
  plain text without control characters, up to 300 bytes, which a web page
  still escapes; and a `Precision`, with `Unknown` for a kind this crate
  doesn't know. `House` is also any single named place, such as a station, so
  it doesn't promise a street address.
- **`Nominatim`**: `/search` read as `geocodejson`. The base URL is https
  without credentials, a query or a fragment; it may have a path and may be on
  a private network. Redirects are refused, a reply stops at 1 MiB once
  decompressed, and nothing is retried.
- **Turns**: requests to one host start at least a second apart, across every
  `Nominatim` in the process, your own server's included. A lookup waits up to
  `timeout` for its turn, or fails with `Busy` and sends nothing, and then up
  to `timeout` again for the reply: 20 s in all by default. A dropped lookup
  gives up its place.
- **`Error`**: `NoAnswer` and `TimedOut` (with reqwest's error as the source),
  `TooManyRequests` (with the wait from `Retry-After`, if it can be read),
  `Refused`, `Redirected`, `TooLarge`, `BadReply`, `Busy`, `Client` and
  `InvalidInput`.
- **`testing::FakeGeocoder`** (feature `testing`): answers with the candidates
  or the error a test sets, and records each query.

## Privacy

The query's text is in no error, in none of its causes, and in no `Debug`. Nor
is the service's reply, which repeats it. A `Candidate`'s `Debug` leaves out
its label and coordinates. The crate logs nothing. The service itself, and any
proxy that opens its TLS, sees the text.

## TLS

reqwest 0.13 on rustls, with no crypto provider: install one as the process's
default, or give the builder a `reqwest::ClientBuilder` that has its own.
`build()` panics with neither. Any provider works. From rustls 0.23.48, ring's
`default_provider` is marked deprecated because ring has no post-quantum
algorithms; aws-lc-rs has them. The same `ClientBuilder` takes the app's own
roots or proxy; its user agent, redirect, retry, https-only and verbose
settings are replaced.

## What isn't

Coordinates to an address, address components, bounding boxes, a cache, and
falling back from one backend to another, which would send an address to a
second company unasked.
