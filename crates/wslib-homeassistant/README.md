# wslib-homeassistant

An app running as a Home Assistant add-on. `ingress` checks that a request
came through the ingress proxy, and reads the user and base path the proxy
names. Requests as the proxy sends them come with the `testing` feature.

The `location` feature reads where a Home Assistant says it is, for an add-on
or for any app with a token: see
[Home Assistant's location](#home-assistants-location).

Needs `wslib-http-scaffold` 0.2, for `BasePath` and
`Spa::base_from`.

```rust
use wslib_homeassistant::ingress::{self, Caller, Peers};
use wslib_http_scaffold::Spa;

let peers = Peers::home_assistant().exempt("/healthz");
let app = Router::new()
    .route("/api/me", get(async |caller: Option<Caller>| /* … */))
    .merge(wslib_http_scaffold::health())
    .fallback_service(Spa::from_dir("/usr/share/my-app/ui").base_from(ingress::spa_base));
let app = ingress::gate(app, &peers);
```

The router must be served with `ConnectInfo<SocketAddr>`, as
`wslib-http-server` does; a request without it is no trusted peer's.

## Gate or recognise

- **`gate(router, &peers)`** when Ingress is the only way in. Any peer not in
  `peers` is a 403 error body on every path but the exempt ones.
- **`recognise(router, &peers)`** when the same port also serves the app's
  own sign-in. Nobody is refused; a request from a trusted peer carries the
  arrival proof, and the proxy's headers are read on that request alone.
- **`gate_unless(router, &peers, open)`** when that sign-in is turned on and
  off while the app serves: `gate` while `open()` is false, `recognise` while
  it is true. A flip takes effect on the next request; a session or WebSocket
  admitted while open is the app's to end. `open` is synchronous, so what it
  reads (an `AtomicBool`, say) is loaded before the first request is served.

The proof is set only by these three, on a request whose connection's peer,
canonicalised (`::ffff:172.30.32.2` is `172.30.32.2`), is trusted.
`ingress::arrived(&extensions)` reads it. Any of them in the process sets it,
so wrap only the routers that face the proxy. It lives in that request's
extensions alone: a long-lived connection (a WebSocket) reads `Caller` and
`IngressBase` before the upgrade and keeps them.

## What's here

- **`Peers`**: `home_assistant()` is the Supervisor at `172.30.32.2`;
  `new(addresses)` names others. `with_loopback()` adds `127.0.0.1` and `::1`,
  which trusts every process in the container, and with `host_network` every
  process on the host, so it is never the default. `exempt(path)` answers that
  exact URI path to anyone under `gate`: `/healthz` exempt leaves `/healthz/`
  refused. `refusal(sentence)` replaces the 403's sentence.
- **`USER_ID`, `USER_NAME`, `DISPLAY_NAME`, `INGRESS_PATH`**: the header
  names, lowercase.
- **`Caller`** (`id`, `name`, `display_name`), extracted as `Option<Caller>`
  from `X-Remote-User-Id`, `-Name` and `-Display-Name`. None when the request
  did not arrive or the id is empty or absent; an empty or absent name is the
  id, an empty display name is none. A header sent twice, or not UTF-8, is a
  400 naming it. `ingress::caller(&parts)` reads the same for code that sees
  only the request's head.
- **`IngressBase(Option<BasePath>)`**: `X-Ingress-Path` on a request that
  arrived, for a link or a `Location`. One that is not a `BasePath` is a 400
  `x-ingress-path: <why>`.
- **`spa_base`**: the same, as a `Spa::base_from` hook, so `index.html` is
  served with `<base href>` for the ingress path and the bundle runs under it.
- **`testing::trusted(request)`** (feature `testing`): the request as if from
  the Supervisor. **`testing::RemoteUser::new(id).name(..).display_name(..)
  .on(request)`** adds the user headers.

No store, roles or audit: what a caller may do is the app's.

## Home Assistant's location

With the `location` feature:

```rust
use wslib_homeassistant::location::{Error, HomeAssistant};

// An add-on, through the Supervisor's proxy:
let home_assistant = HomeAssistant::supervisor()?.build()?;
// Any other app, with a long-lived access token:
let home_assistant = HomeAssistant::builder("http://homeassistant.local:8123", token).build()?;

match home_assistant.location().await {
    Ok(location) => { /* location.coordinates, .time_zone, .country: each may be None */ }
    Err(Error::Unauthorised { .. }) => { /* the token, or homeassistant_api */ }
    Err(Error::Unavailable { .. }) => { /* not up, or still starting: try later */ }
    Err(e) => { /* safe to log: it holds neither the token nor the reply */ }
}
```

**An add-on needs `homeassistant_api: true` in its `config.yaml`.** Without it
the Supervisor answers 401, which is `Unauthorised`. While Home Assistant is
not up the Supervisor answers 502, which is `Unavailable`. The app says whether
it is an add-on; this crate doesn't guess.

- **`HomeAssistant`**: one `GET <base>/api/config` per `location()`, with no
  retry. The base URL is http or https and may have a path, but no credentials,
  query or fragment. The whole reply has 10 s unless `timeout` says otherwise,
  and stops at 1 MiB once decompressed. A redirect is an error, as following
  it could carry the token elsewhere.
- **`Location`**: `coordinates`, both or neither. They are `None` when either
  is missing, malformed or out of range, and at 0, 0, which is what Home
  Assistant starts with. `time_zone` has the form of an IANA name, up to 64
  bytes, but isn't looked up; `UTC` is also what Home Assistant starts with.
  `country` is two letters in capitals. One that is blank or odd is `None`, and
  the others are kept. `Debug` leaves the coordinates out.
- **`testing::Config`** (with `testing` too): `.coordinates(..)`,
  `.time_zone(..)` and `.country(..)` on a Home Assistant nobody has set up.
  `location()` is the `Location` it reads as, and `json()` the reply for a
  loopback server.

### http, proxies and TLS

Over http the token crosses the network in the clear: fine inside the add-on
network, and the app's decision on a LAN. **An http request never goes through
a proxy**, neither one from `HTTP_PROXY` or `ALL_PROXY` nor one set on the
app's `ClientBuilder`, as the proxy would read the token. An https request may,
since a proxy only tunnels it.

`location` alone has no TLS and needs no crypto provider. https needs the `tls`
feature and a rustls provider, installed as the process's default or set on the
`reqwest::ClientBuilder` given to `client(..)`, which also takes the app's own
roots.

If `tls`, or any other crate in the app, turns on reqwest's rustls, reqwest
wants a provider even for plain http. `build()` then gives
`Error::NoCryptoProvider` when the process has none. With a `ClientBuilder` of
the app's own it can't tell, and reqwest panics if there is no provider there
either. An app on reqwest's `rustls` feature, which carries a provider of its
own, passes `ClientBuilder::new()` or installs one.
