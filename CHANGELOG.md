# Change Log

All notable changes to this project will be documented in this file. This project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Scaleway: use an empty record name instead of `@` for zone apex records, filter listed records by exact name, and paginate `list_rrset` results. Listing apex records previously returned an empty set because Scaleway stores apex records with an empty name, causing read-modify-write updates to drop existing apex records.

## [0.6.7] - 2026-12-29

### Fixed
- RFC 2136: updates of a name outside the given zone return an error that names both, where they panicked before.

## [0.6.6] - 2026-12-13

### Changed
- reqwest's `http2`, `gzip` and `deflate` features moved behind the new `http2` and `compression` crate features, both on by default. Crates that disable default features no longer have them forced onto every reqwest client in their build; add the features back to keep HTTP/2 and response compression.

### Fixed
- Cloudflare: find zones of internationalized domains, whose names the API returns in Unicode, and compare zone names ignoring ASCII case; DNS-01 challenges and record updates for IDN domains failed with "No Cloudflare zone found".

## [0.6.5] - 2026-12-03

### Fixed
- OVH: unquote TXT targets, which OVH returns quoted, when listing and comparing records; existing SPF records were not recognised, so each update added another one.
- hosting.de: always send the priority of MX and SRV records, which was dropped when 0 and made SRV updates fail with error 48208; accept `null` priority, TTL and zone status in responses; wait while a zone is `blocked` by a pending change instead of failing; send CNAME, NS, MX and SRV targets without the trailing dot so existing records match.
- netcup: send the `Authorization` header in title case; netcup's REST API ignores the lowercase header name and failed every request with "Authentication token was not passed".
- Route53: accept alias record sets, which have no `TTL` or `ResourceRecords`, in `ListResourceRecordSets` responses; RRSet operations failed with `missing field TTL` when the listed page contained one. Alias record sets are never returned, merged or deleted.

## [0.6.4] - 2026-11-29

### Added
- IONOS Cloud DNS support via `new_ionos_cloud`.
- WEDOS DNS support via `new_wedos` using the REST v2 API.

### Fixed
- Infomaniak: match zone apex records, which the API lists with source `.`, and compare hostname targets without the trailing dot; apex MX and SPF updates failed with `dns_record_already_exists`. MX records listed by `list_rrset` now read the priority from the target.

## [0.6.3] - 2026-11-23

### Added
- Regfish DNS support via `new_regfish`.

### Fixed
- Akamai EdgeDNS: sign PUT requests without a content hash, as EdgeGrid only hashes POST bodies; record updates were rejected with HTTP 401. The account switch key is now sent as the `accountSwitchKey` query parameter, and the nonce is random.

## [0.6.2] - 2026-11-13

### Added
- Contabo DNS support.
- netcup REST API (API key only, CloudDNS domains) support via `new_netcup_rest`.

## [0.6.1] - 2026-11-01

### Added
- Zone.eu (ZoneID API v2) support.
- `CONTRIBUTING.md` with build, test and new provider instructions.
- ClouDNS: TLSA record support.
- Selectel (DNS API v2) support.

### Fixed
- Azure DNS: send a single `Content-Type` header on the token request, which Azure AD rejected with HTTP 400 "Invalid Header".
- TencentCloud: send the required `RecordLine` parameter on `CreateRecord`, which DNSPod rejected with `MissingParameter: RecordLine`.
- DNSMadeEasy: name zone apex records with an empty string instead of `@`, which the API rejected with "Record name '@' contains invalid characters", and match listed records by name.
- LuaDNS: send and read TXT content as raw text instead of zone-file quoted strings, which LuaDNS stored with literal quotes.

## [0.6.0] - 2026-10-15

### Changed
- Replaced `base64` with `encodify`.
- HTTP redirects are no longer followed by any provider; a 3xx response is returned as an error.
- Response bodies included in error messages are truncated to 512 bytes.

### Fixed
- Alidns, HuaweiCloud, Lightsail, OracleCloud, Route53, TencentCloud and Volcengine reject regions that are not 1 to 64 characters from `[a-z0-9-]` (new `Error::InvalidRegion`).
- Mythic Beasts: fix HTTP 400 `invalid_request` on every login (followed by HTTP 429 from repeated logins) caused by sending a second `Content-Type: application/json` header on the token request.
- Joker: stop sending a duplicate `Content-Type: application/json` header alongside the form content type on every request.
- BlueCat v2, EdgeDNS and TencentCloud: send a single `Content-Type` header instead of appending to the default one.

## [0.5.9] - 2026-09-26

### Added
- PowerDNS authoritative API support.

### Changed
- Replaced `chrono` with `jiff`.

## [0.5.8] - 2026-09-11

### Fixed
- Scaleway: append a trailing dot to CNAME, NS, MX and SRV hostname targets.

## [0.5.7] - 2026-09-04

### Changed
- Update `quick-xml` to 0.42.

### Fixed
- Exoscale: fix HTTP 403 "Invalid request signature" on every API call by signing the request body.

## [0.5.6] - 2026-08-08

### Added
- Simply.com support.

### Fixed
- Plesk: identify the zone with the `domain` query parameter the REST API requires instead of a `site_id` field.
- NameSilo: clamp the TTL to the range the API accepts and strip the trailing dot from records.

## [0.5.5] - 2026-08-02

### Fixed
- INWX: resolve the managed DNS zone by walking up the origin labels instead of using the origin verbatim (#79).
- Spaceship: send the TLSA `port` as the underscore-prefixed string the API requires (`"_995"`) instead of a number, and match TLSA RRsets returned in that form (#81).
- NameSilo: drop the default `Content-Type: application/json` request header, which made the API ignore `type=xml` and answer with JSON.

## [0.5.4] - 2026-07-12

### Added
- OVH: add US OVH Endpoint.
- Hetzner: add TLSA support.

### Changed
- Include body snippet in deserialization failure messages.

### Fixed
- deSEC: resolve the managed DNS zone by walking up the origin labels instead of using the origin verbatim (#72).
- DNSMadeEasy: send `gtdLocation: "DEFAULT"` on record creation to fix HTTP 500 errors when publishing records.
- Hetzner: fix RRset write paths.
- ClouDNS: retry when the API signals rate limiting in the response body instead of via HTTP 429 (#78).

## [0.5.3] - 2026-06-19

### Fixed
- Namecheap: corrected the behavior of the set_hosts command when adding a TXT record.
- Mythic Beasts: resolve the managed DNS zone by walking up the origin labels instead of using the origin verbatim (#70).

## [0.5.2] - 2026-06-15

### Fixed
- Porkbun: fix `set_rrset` silently failing to publish a new single-record RRset (#67).
- Infomaniak: resolve the managed DNS zone by walking up the origin labels instead of using the origin verbatim (#66).
- Vultr: send long TXT values (DKIM keys >255 bytes) as a single quoted string instead of multiple quoted segments.

## [0.5.1] - 2026-06-06

### Changed
- HTTP: retry on 503 in addition to 429, back off when no `Retry-After` is present, and cap the retry delay at 60s.

### Fixed
- TransIP: append a trailing dot to CNAME, NS, MX and SRV hostname targets.
- deSEC: fix `set_rrset` returning "Not found" when creating a record that does not yet exist.
- INWX: accept record IDs returned as JSON strings.

## [0.5.0] - 2026-05-28

### Added
- New RRSet-oriented API: `set_rrset`, `add_to_rrset`, `remove_from_rrset`. See `PROMPT.md` for per-provider migration plan.
- TransIP: expose `global_key` parameter on `new_transip` so callers without an IP whitelist can mint global-scope tokens.
- HTTP: add `HttpClient::set_header` (insert) alongside the existing `with_header` (append).

### Changed
- Hetzner: chunk long TXT values (DKIM keys >255 bytes) into multiple quoted segments.
- Cloudflare: chunk long TXT values (DKIM keys >255 bytes) into multiple quoted segments so wire chunk boundaries are predictable for propagation checks.
- HTTP: preserve response body in `Error::Api` for all non-success status codes.

### Fixed
- Infomaniak fixes (#57).
- Namecheap (#58): fix duplicate `Content-Type` header that IIS rejected as invalid.
- TransIP fixes (#59): shorten nonce to fit the API's 6-32 character limit, accept PKCS#1 (`BEGIN RSA PRIVATE KEY`) PEMs in addition to PKCS#8.
- RFC 2136: fix RRSET when publishing multiple records at the same owner (e.g. two TLSA).
- Netcup: SRV records now send `priority` in the dedicated field and `weight port target` in `destination` (fixes 4013 "destination of SRV entry is in wrong format").

## [0.4.1] - 2026-05-20

### Changed
- Route53: chunk TXT records into 255-byte character-strings.
- DeSEC: use `PATCH` instead of `POST` for create.

## [0.4.0] - 2026-05-18

### Added
- 62 new DNS provider integrations: Akamai Edge DNS, Alibaba Cloud DNS, ArvanCloud, AutoDNS, AWS Lightsail, Azure DNS, Baidu Cloud DNS, BlueCat Address Manager v2, ClouDNS, Constellix, cPanel, DDNSS.de, DNS Made Easy, Domeneshop, DreamHost, DuckDNS, Dynu, EasyDNS, Exoscale, FreeMyIP, Gandi v5, Gcore, GleSYS, GoDaddy, Hetzner DNS, hosting.de, Hostinger, Huawei Cloud DNS, Hurricane Electric, IBM Cloud (SoftLayer), Infoblox NIOS, Infomaniak, INWX, IONOS, IPv64, Joker, Linode, LuaDNS, Mythic Beasts, Name.com, Namecheap, NameSilo, netcup, Netlify, Nifcloud, NS1, Oracle Cloud DNS, Plesk, SafeDNS, Scaleway, Tencent Cloud DNSPod, TransIP, UltraDNS, Vercel, Volcano Engine, Vultr, Websupport, Yandex Cloud DNS.

### Removed
- Legacy `X-Auth-*` Cloudflare authentication method.

## [0.3.1] - 2026-05-12

### Fixed
- RFC2136 TSIG: fix regression related to multiplexer.

## [0.3.0] - 2026-05-11

### Fixed
- OVH + Google Cloud DNS: fix FQDN handling for `MX` and `SRV` records.
- Route53: fix changeset error resolution.
- deSEC: use empty `subname` for apex records instead of `@`, which the API rejects.
- Cloudflare: wrap `TXT` record content in double quotes (RFC 1035) to suppress dashboard warnings.

## [0.2.6] - 2026-04-30

### Fixed
- Route53: fix serialization format (#44).

## [0.2.5] - 2026-04-28

### Changed
- BunnyDNS: use subdomain as name of record instead of FQDN.

### Fixed
- RFC2136: chunk TXT records.

## [0.2.4] - 2026-04-23

### Changed
- Google Cloud DNS: chunk TXT records into 255-character strings when updating records.

### Fixed
- desec.io: fixes and verification.

## [0.2.3] - 2026-04-22

### Fixed
- deSEC: include trailing dots on MX, SRV, CNAME and NS record values, as required by the API.
- Cloudflare: check zone subdomains when finding zones (#39).

## [0.2.2] - 2026-04-21

### Fixed
- `CAA` record updates for Cloudflare provider.

## [0.2.1] - 2026-04-19

### Fixed
- Deletion by record in RFC2136, Cloudflare and DigitalOcean providers.

### Deprecated
- `new_rfc2136_sig0`.

## [0.2.0] - 2026-04-17

### Added
- Route53 provider support (contributed by @jimmystewpot) (#23).
- Google Cloud DNS provider support (contributed by @jimmystewpot) (#36).
- Bunny provider support (contributed by @angeloanan) (#24).
- Porkbun provider support (contributed by @jeffesquivels) (#31).
- DNSimple provider support (contributed by @NelsonVides) (#33).
- Spaceship provider support (contributed by @matserix) (#34).

### Changed
- Update `hickory_client` with feature flag for `ring` and `aws-lc-rs` (#29).

## [0.1.6] - 2025-10-31

### Fixed
- deSec fixes.

## [0.1.5] - 2025-07-27

### Added
- OVH provider.

## [0.1.4] - 2025-07-27

### Added
- desec.io provider.
- Retry function to http client.

### Changed
- Moved `strip_origin_from_name` from `digitalocean` to `lib`.

### Fixed
- Cargo test.

## [0.1.3] - 2025-07-16

### Added
- DigitalOcean provider.

## [0.1.2] - 2024-04-18

### Fixed
- Parsing IPv6 addresses.

## [0.1.1] - 2024-04-17

### Fixed
- Minor fixes.

## [0.1.0] - 2024-04-16

### Added
- Initial release.
