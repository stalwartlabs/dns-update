/*
 * Copyright Stalwart Labs LLC See the COPYING
 * file at the top-level directory of this distribution.
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

use crate::{
    DnsRecord, DnsRecordType, Error, IntoFqdn,
    http::{HttpClient, HttpClientBuilder, HttpRequest},
    utils::{
        format_caa, parse_caa, parse_mx, parse_srv, parse_tlsa, strip_origin_from_name,
        strip_trailing_dot,
    },
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const DEFAULT_API_ENDPOINT: &str = "https://api.wedos.com/v2/dns";
const PAGE_SIZE: usize = 1000;
const ZONE_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct WedosProvider {
    client: HttpClient,
    endpoint: String,
    zones: Arc<Mutex<HashMap<String, (String, Instant)>>>,
}

#[derive(Deserialize)]
struct Response<T> {
    #[serde(deserialize_with = "deserialize_number")]
    code: u64,
    msg: String,
    request_id: Option<String>,
    data: Option<T>,
}

#[derive(Deserialize)]
struct Page<T> {
    #[serde(flatten)]
    items: T,
    total: Option<u64>,
}

#[derive(Deserialize)]
struct Domains {
    domain: Vec<Domain>,
}

#[derive(Deserialize)]
struct Domain {
    name: String,
}

#[derive(Deserialize)]
struct Rows {
    row: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    #[serde(rename = "ID", deserialize_with = "deserialize_number")]
    id: u64,
    name: String,
    #[serde(deserialize_with = "deserialize_number")]
    ttl: u64,
    rdtype: String,
    rdata: String,
}

#[derive(Serialize)]
struct NewRow<'a> {
    name: &'a str,
    ttl: u32,
    #[serde(rename = "type")]
    record_type: &'static str,
    rdata: String,
}

enum Change {
    Set(u32),
    Add(u32),
    Remove,
}

impl WedosProvider {
    pub(crate) fn new(token: impl AsRef<str>, timeout: Option<Duration>) -> Self {
        Self {
            client: HttpClientBuilder::default()
                .with_header("Authorization", format!("Bearer {}", token.as_ref()))
                .with_timeout(timeout)
                .build(),
            endpoint: DEFAULT_API_ENDPOINT.to_string(),
            zones: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_endpoint(mut self, endpoint: impl AsRef<str>) -> Self {
        self.endpoint = endpoint.as_ref().to_string();
        self
    }

    async fn request<T: DeserializeOwned>(
        &self,
        request: HttpRequest,
        retry: bool,
    ) -> crate::Result<Option<T>> {
        let response: Response<T> = if retry {
            request.send_with_retry(3).await?
        } else {
            request.send().await?
        };
        let code = response.code;
        if code != 1000 {
            return Err(Error::Api(format!(
                "WEDOS code {code}: {} (request ID: {})",
                response.msg,
                response.request_id.as_deref().unwrap_or("unknown")
            )));
        }
        Ok(response.data)
    }

    async fn zone(&self, origin: &str) -> crate::Result<String> {
        if let Ok(cache) = self.zones.lock()
            && let Some((zone, expires)) = cache.get(origin)
            && Instant::now() < *expires
        {
            return Ok(zone.clone());
        }
        let mut page = 1;
        let mut count = 0;
        let mut best: Option<String> = None;
        loop {
            let url = format!(
                "{}/domains?page={page}&page_limit={PAGE_SIZE}",
                self.endpoint
            );
            let result: Page<Domains> = self
                .request(self.client.get(url), true)
                .await?
                .ok_or_else(|| Error::Response("WEDOS domain list missing data".into()))?;
            let len = result.items.domain.len();
            count += len;
            for domain in result.items.domain {
                let zone = domain.name.trim_end_matches('.').to_ascii_lowercase();
                if valid_zone(&zone)
                    && is_within_zone(origin, &zone)
                    && best
                        .as_ref()
                        .is_none_or(|current| zone.len() > current.len())
                {
                    best = Some(zone);
                }
            }
            if finished_page(len, count, result.total)? {
                break;
            }
            page += 1;
        }
        let zone = best.ok_or(Error::NotFound)?;
        if let Ok(mut cache) = self.zones.lock() {
            cache.insert(
                origin.to_string(),
                (zone.clone(), Instant::now() + ZONE_CACHE_TTL),
            );
        }
        Ok(zone)
    }

    async fn list_at(
        &self,
        zone: &str,
        name: &str,
        record_type: DnsRecordType,
    ) -> crate::Result<Vec<Row>> {
        let mut page = 1;
        let mut count = 0;
        let mut rows = Vec::new();
        loop {
            let url = format!(
                "{}/domains/{zone}/rows?page={page}&page_limit={PAGE_SIZE}",
                self.endpoint
            );
            let result: Page<Rows> = self
                .request(self.client.get(url), true)
                .await?
                .ok_or_else(|| Error::Response("WEDOS row list missing data".into()))?;
            let len = result.items.row.len();
            count += len;
            rows.extend(result.items.row.into_iter().filter(|row| {
                row.name.trim_end_matches('.').eq_ignore_ascii_case(name)
                    && row.rdtype.eq_ignore_ascii_case(record_type.as_str())
            }));
            if finished_page(len, count, result.total)? {
                break;
            }
            page += 1;
        }
        Ok(rows)
    }

    async fn target(&self, name: &str, origin: &str) -> crate::Result<(String, String)> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let origin = origin.trim_end_matches('.').to_ascii_lowercase();
        let zone = self.zone(&origin).await?;
        if !is_within_zone(&name, &zone) {
            return Err(Error::Api(format!(
                "WEDOS record name {name} is outside zone {zone}"
            )));
        }
        let relative = strip_origin_from_name(&name, &zone, Some(""));
        Ok((zone, relative))
    }

    async fn change(
        &self,
        name: &str,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
        origin: &str,
        change: Change,
    ) -> crate::Result<()> {
        let mut desired = Vec::new();
        for record in records {
            if record.as_type() != record_type {
                return Err(Error::Api(format!(
                    "RRSet record type mismatch: expected {}, got {}",
                    record_type.as_str(),
                    record.as_type().as_str()
                )));
            }
            let record = normalize(record);
            if !desired.contains(&record) {
                desired.push(record);
            }
        }
        if desired.is_empty() && !matches!(change, Change::Set(_)) {
            return Ok(());
        }
        if !desired.is_empty() && matches!(change, Change::Set(0)) {
            return Err(Error::Api("WEDOS TTL must be non-zero".into()));
        }
        let (zone, relative) = self.target(name, origin).await?;
        let rows = self.list_at(&zone, &relative, record_type).await?;
        let existing: Vec<_> = rows
            .into_iter()
            .map(|row| {
                let record = normalize(parse_record(record_type, &row.rdata)?);
                let ttl = u32::try_from(row.ttl)
                    .map_err(|e| Error::Parse(format!("invalid WEDOS TTL: {e}")))?;
                Ok((row.id, ttl, record))
            })
            .collect::<crate::Result<_>>()?;
        let ttl = match change {
            Change::Set(ttl) => ttl,
            Change::Add(ttl) => existing.first().map_or(ttl, |row| row.1),
            Change::Remove => 0,
        };
        let replace_ttl =
            matches!(change, Change::Set(_)) && existing.iter().any(|row| row.1 != ttl);
        for (id, _, record) in &existing {
            let delete = match change {
                Change::Set(_) => replace_ttl || !desired.contains(record),
                Change::Add(_) => false,
                Change::Remove => desired.contains(record),
            };
            if delete {
                let url = format!("{}/domains/{zone}/rows/{id}", self.endpoint);
                self.request::<serde_json::Value>(self.client.delete(url), false)
                    .await?;
            }
        }
        if !matches!(change, Change::Remove) {
            for record in desired {
                if !replace_ttl && existing.iter().any(|row| row.2 == record) {
                    continue;
                }
                let body = NewRow {
                    name: &relative,
                    ttl,
                    record_type: record_type.as_str(),
                    rdata: render_record(record),
                };
                let url = format!("{}/domains/{zone}/rows", self.endpoint);
                self.request::<serde_json::Value>(self.client.post(url).with_body(body)?, false)
                    .await?;
            }
        }
        let url = format!("{}/domains/{zone}/commit", self.endpoint);
        self.request::<serde_json::Value>(self.client.post(url), false)
            .await?;
        Ok(())
    }

    pub(crate) async fn set_rrset(
        &self,
        name: impl IntoFqdn<'_>,
        record_type: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: impl IntoFqdn<'_>,
    ) -> crate::Result<()> {
        self.change(
            &name.into_name(),
            record_type,
            records,
            &origin.into_name(),
            Change::Set(ttl),
        )
        .await
    }

    pub(crate) async fn add_to_rrset(
        &self,
        name: impl IntoFqdn<'_>,
        record_type: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: impl IntoFqdn<'_>,
    ) -> crate::Result<()> {
        self.change(
            &name.into_name(),
            record_type,
            records,
            &origin.into_name(),
            Change::Add(ttl),
        )
        .await
    }

    pub(crate) async fn remove_from_rrset(
        &self,
        name: impl IntoFqdn<'_>,
        record_type: DnsRecordType,
        records: Vec<DnsRecord>,
        origin: impl IntoFqdn<'_>,
    ) -> crate::Result<()> {
        self.change(
            &name.into_name(),
            record_type,
            records,
            &origin.into_name(),
            Change::Remove,
        )
        .await
    }

    pub(crate) async fn list_rrset(
        &self,
        name: impl IntoFqdn<'_>,
        record_type: DnsRecordType,
        origin: impl IntoFqdn<'_>,
    ) -> crate::Result<Vec<DnsRecord>> {
        let (zone, relative) = self.target(&name.into_name(), &origin.into_name()).await?;
        self.list_at(&zone, &relative, record_type)
            .await?
            .into_iter()
            .map(|row| parse_record(record_type, &row.rdata))
            .collect()
    }
}

fn deserialize_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Number {
        Integer(u64),
        String(String),
    }

    match Number::deserialize(deserializer)? {
        Number::Integer(value) => Ok(value),
        Number::String(value) => value.parse().map_err(serde::de::Error::custom),
    }
}

fn finished_page(len: usize, count: usize, total: Option<u64>) -> crate::Result<bool> {
    if let Some(total) = total {
        if len == 0 && (count as u64) < total {
            return Err(Error::Response("WEDOS returned an incomplete page".into()));
        }
        Ok(count as u64 >= total)
    } else {
        Ok(len < PAGE_SIZE)
    }
}

fn is_within_zone(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone)
        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn normalize(mut record: DnsRecord) -> DnsRecord {
    fn hostname(value: &mut String) {
        if value != "." {
            *value = strip_trailing_dot(value).to_ascii_lowercase();
        }
    }
    match &mut record {
        DnsRecord::CNAME(name) | DnsRecord::NS(name) => hostname(name),
        DnsRecord::MX(mx) => hostname(&mut mx.exchange),
        DnsRecord::SRV(srv) => hostname(&mut srv.target),
        _ => {}
    }
    record
}

fn render_record(record: DnsRecord) -> String {
    match record {
        DnsRecord::CNAME(name) | DnsRecord::NS(name) => name.into_fqdn().into_owned(),
        DnsRecord::MX(mx) => format!("{} {}", mx.priority, mx.exchange.into_fqdn()),
        DnsRecord::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            srv.target.into_fqdn()
        ),
        DnsRecord::CAA(caa) => format_caa(caa),
        other => other.to_string(),
    }
}

fn parse_record(record_type: DnsRecordType, content: &str) -> crate::Result<DnsRecord> {
    Ok(match record_type {
        DnsRecordType::A => DnsRecord::A(
            content
                .parse()
                .map_err(|e| Error::Parse(format!("invalid WEDOS A record: {e}")))?,
        ),
        DnsRecordType::AAAA => DnsRecord::AAAA(
            content
                .parse()
                .map_err(|e| Error::Parse(format!("invalid WEDOS AAAA record: {e}")))?,
        ),
        DnsRecordType::CNAME => DnsRecord::CNAME(
            if content == "." {
                content
            } else {
                strip_trailing_dot(content)
            }
            .to_string(),
        ),
        DnsRecordType::NS => DnsRecord::NS(
            if content == "." {
                content
            } else {
                strip_trailing_dot(content)
            }
            .to_string(),
        ),
        DnsRecordType::MX => {
            let mut record = parse_mx(content)?;
            if let DnsRecord::MX(mx) = &mut record
                && mx.exchange.is_empty()
                && content.split_whitespace().last() == Some(".")
            {
                mx.exchange = ".".into();
            }
            record
        }
        DnsRecordType::TXT => DnsRecord::TXT(content.to_string()),
        DnsRecordType::SRV => {
            let mut record = parse_srv(content)?;
            if let DnsRecord::SRV(srv) = &mut record
                && srv.target.is_empty()
                && content.split_whitespace().last() == Some(".")
            {
                srv.target = ".".into();
            }
            record
        }
        DnsRecordType::TLSA => parse_tlsa(content)?,
        DnsRecordType::CAA => parse_caa(content.trim())?,
    })
}
