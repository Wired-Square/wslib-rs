# Changelog

## 0.1.0

- `Geocoder`: a dyn-compatible trait from a `Query` to a list of `Candidate`s,
  with the backend's `Attribution`.
- `Nominatim`: the public service or a self-hosted one over https, its
  requests a second apart for each host in the process. No redirects, no
  retries, a timeout and a 1 MiB reply limit.
- `Query`: text, language, country and limit, each checked when set.
- `Error`: typed, with its causes through `source()` and the query's text in
  none of them.
- `testing::FakeGeocoder` behind the `testing` feature.
