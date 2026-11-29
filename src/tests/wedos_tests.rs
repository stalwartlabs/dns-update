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

#[cfg(test)]
mod tests {
    use crate::{
        CAARecord, DnsRecord, DnsRecordType, DnsUpdater, Error, KeyValue, MXRecord, SRVRecord,
        TLSARecord, TlsaCertUsage, TlsaMatching, TlsaSelector, http::HttpClientBuilder,
        providers::wedos::WedosProvider,
    };
    use mockito::{Matcher, Mock, ServerGuard};
    use serde_json::{Value, json};

    fn provider(server: &ServerGuard) -> WedosProvider {
        WedosProvider::new("secret", None).with_endpoint(server.url())
    }

    fn response(data: Value) -> String {
        json!({"code": "1000", "msg": "OK", "request_id": "request", "data": data}).to_string()
    }

    fn zones(server: &mut ServerGuard) -> Mock {
        server
            .mock("GET", "/domains")
            .match_header("authorization", "Bearer secret")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("page".into(), "1".into()),
                Matcher::UrlEncoded("page_limit".into(), "1000".into()),
            ]))
            .with_body(response(
                json!({"domain":[{"name":"example.com"}],"total":1}),
            ))
            .create()
    }

    fn rows(server: &mut ServerGuard, rows: Value) -> Mock {
        server
            .mock("GET", "/domains/example.com/rows")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("page".into(), "1".into()),
                Matcher::UrlEncoded("page_limit".into(), "1000".into()),
            ]))
            .with_body(response(json!({"row":rows})))
            .create()
    }

    fn commit(server: &mut ServerGuard) -> Mock {
        server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .create()
    }

    fn row(id: u32, name: &str, typ: &str, data: &str, ttl: u32) -> Value {
        json!({"ID":id.to_string(), "name":name, "ttl":ttl.to_string(), "rdtype":typ, "rdata":data})
    }

    async fn check_live_zone(endpoint: &str, token: &str, zone: &str) -> Result<(), String> {
        let client = HttpClientBuilder::default()
            .with_header("Authorization", format!("Bearer {token}"))
            .build();
        let mut url = reqwest::Url::parse(endpoint).map_err(|err| err.to_string())?;
        url.path_segments_mut()
            .map_err(|_| "invalid WEDOS API endpoint")?
            .pop_if_empty()
            .push("domains")
            .push(zone);
        let response: Value = client
            .get(url.to_string())
            .send()
            .await
            .map_err(|err| err.to_string())?;
        if response["code"] != "1000" && response["code"] != 1000 {
            return Err("WEDOS zone lookup failed".into());
        }
        let domain = &response["data"]["domain"];
        if !domain["name"]
            .as_str()
            .is_some_and(|name| name.trim_end_matches('.').eq_ignore_ascii_case(zone))
            || domain["status"] != "active"
            || domain["type"] != "primary"
        {
            return Err("WEDOS zone must be an active primary zone".into());
        }
        for field in ["changed", "reload_pending"] {
            if domain[field] != "0" && domain[field] != 0 {
                return Err(format!("WEDOS zone has pending or unknown {field} status"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn live_zone_preflight_fails_closed() {
        let mut server = mockito::Server::new_async().await;
        for (detail, expected) in [
            (
                json!({"name":"example.com", "status":"active", "type":"primary", "changed":"0", "reload_pending":0}),
                true,
            ),
            (
                json!({"name":"example.com", "status":"active", "type":"primary", "changed":1, "reload_pending":0}),
                false,
            ),
            (
                json!({"name":"example.com", "status":"active", "type":"primary", "changed":0, "reload_pending":"1"}),
                false,
            ),
            (
                json!({"name":"example.com", "status":"active", "type":"primary", "changed":0}),
                false,
            ),
            (
                json!({"name":"example.com", "status":"active", "type":"secondary", "changed":0, "reload_pending":0}),
                false,
            ),
            (
                json!({"name":"other.com", "status":"active", "type":"primary", "changed":0, "reload_pending":0}),
                false,
            ),
        ] {
            let mock = server
                .mock("GET", "/domains/example.com")
                .match_header("authorization", "Bearer secret")
                .with_body(response(json!({"domain":detail})))
                .create();
            assert_eq!(
                check_live_zone(&server.url(), "secret", "example.com")
                    .await
                    .is_ok(),
                expected
            );
            mock.assert();
        }
    }

    #[tokio::test]
    async fn set_diff_and_commit() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(
            &mut server,
            json!([
                row(1, "www", "A", "192.0.2.1", 300),
                row(2, "www", "A", "192.0.2.2", 300),
                row(3, "www", "TXT", "untouched", 300),
                row(4, "other", "A", "192.0.2.4", 300)
            ]),
        );
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/2")
            .with_body(response(Value::Null))
            .create();
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .match_body(Matcher::Json(
                json!({"name":"www", "ttl":300, "type":"A", "rdata":"192.0.2.3"}),
            ))
            .with_body(response(json!({"row_id":5})))
            .create();
        let committed = commit(&mut server);
        let updater = provider(&server);
        updater
            .set_rrset(
                "www.example.com.",
                DnsRecordType::A,
                300,
                vec![
                    DnsRecord::A("192.0.2.1".parse().unwrap()),
                    DnsRecord::A("192.0.2.3".parse().unwrap()),
                    DnsRecord::A("192.0.2.3".parse().unwrap()),
                ],
                "example.com",
            )
            .await
            .unwrap();
        delete.assert();
        add.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn set_ttl_change_recreates_and_empty_deletes() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([row(1, "", "TXT", "token", 300)]));
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .with_body(response(Value::Null))
            .expect(2)
            .create();
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .match_body(Matcher::Json(
                json!({"name":"", "ttl":600, "type":"TXT", "rdata":"token"}),
            ))
            .with_body(response(Value::Null))
            .expect(1)
            .create();
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .expect(2)
            .create();
        let updater = provider(&server);
        updater
            .set_rrset(
                "example.com",
                DnsRecordType::TXT,
                600,
                vec![DnsRecord::TXT("token".into())],
                "example.com",
            )
            .await
            .unwrap();
        updater
            .set_rrset("example.com", DnsRecordType::TXT, 0, vec![], "example.com")
            .await
            .unwrap();
        delete.assert();
        add.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn add_and_remove_are_idempotent_and_preserve_ttl() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(
            &mut server,
            json!([row(1, "_acme", "TXT", "existing", 600)]),
        );
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .match_body(Matcher::Json(
                json!({"name":"_acme", "ttl":600, "type":"TXT", "rdata":"new"}),
            ))
            .with_body(response(Value::Null))
            .expect(1)
            .create();
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .with_body(response(Value::Null))
            .expect(1)
            .create();
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .expect(2)
            .create();
        let updater = provider(&server);
        updater
            .add_to_rrset(
                "_acme.example.com",
                DnsRecordType::TXT,
                300,
                vec![
                    DnsRecord::TXT("existing".into()),
                    DnsRecord::TXT("new".into()),
                    DnsRecord::TXT("new".into()),
                ],
                "example.com",
            )
            .await
            .unwrap();
        updater
            .remove_from_rrset(
                "_acme.example.com",
                DnsRecordType::TXT,
                vec![
                    DnsRecord::TXT("existing".into()),
                    DnsRecord::TXT("missing".into()),
                    DnsRecord::TXT("existing".into()),
                ],
                "example.com",
            )
            .await
            .unwrap();
        updater
            .add_to_rrset(
                "_acme.example.com",
                DnsRecordType::TXT,
                300,
                vec![],
                "example.com",
            )
            .await
            .unwrap();
        updater
            .remove_from_rrset(
                "_acme.example.com",
                DnsRecordType::TXT,
                vec![],
                "example.com",
            )
            .await
            .unwrap();
        add.assert();
        delete.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn mismatch_rejected_before_requests() {
        let server = mockito::Server::new_async().await;
        let updater = provider(&server);
        let err = updater
            .set_rrset(
                "example.com",
                DnsRecordType::A,
                300,
                vec![DnsRecord::TXT("x".into())],
                "example.com",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Api(s) if s.contains("RRSet record type mismatch")));
    }

    #[tokio::test]
    async fn numeric_response_fields_are_also_supported() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(
            &mut server,
            json!([{
                "ID": 42, "name": "x", "ttl": 300, "rdtype": "TXT", "rdata": "old"
            }]),
        );
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/42")
            .with_body(json!({"code": 1000, "msg": "OK"}).to_string())
            .create();
        let committed = commit(&mut server);
        provider(&server)
            .remove_from_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                vec![DnsRecord::TXT("old".into())],
                "example.com",
            )
            .await
            .unwrap();
        delete.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn malformed_id_or_ttl_fails_before_mutation() {
        for (id, ttl) in [("invalid", "300"), ("42", "invalid"), ("42", "4294967296")] {
            let mut server = mockito::Server::new_async().await;
            let _zone = zones(&mut server);
            let _rows = rows(
                &mut server,
                json!([{
                    "ID": id, "name": "x", "ttl": ttl, "rdtype": "TXT", "rdata": "old"
                }]),
            );
            let delete = server
                .mock("DELETE", "/domains/example.com/rows/42")
                .expect(0)
                .create();
            let commit = server
                .mock("POST", "/domains/example.com/commit")
                .expect(0)
                .create();
            assert!(
                provider(&server)
                    .remove_from_rrset(
                        "x.example.com",
                        DnsRecordType::TXT,
                        vec![DnsRecord::TXT("old".into())],
                        "example.com"
                    )
                    .await
                    .is_err()
            );
            delete.assert();
            commit.assert();
        }
    }

    #[tokio::test]
    async fn zone_lookup_is_cached_across_clones() {
        let mut server = mockito::Server::new_async().await;
        let zones = zones(&mut server);
        let _rows = rows(&mut server, json!([]));
        let updater = provider(&server);
        updater
            .list_rrset("x.example.com", DnsRecordType::TXT, "example.com")
            .await
            .unwrap();
        updater
            .clone()
            .list_rrset("x.example.com", DnsRecordType::A, "example.com")
            .await
            .unwrap();
        zones.assert();
    }

    #[tokio::test]
    async fn encoding_complex_records() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([]));
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .expect(4)
            .create();
        let cases = [
            (
                DnsRecordType::MX,
                DnsRecord::MX(MXRecord {
                    priority: 10,
                    exchange: "MAIL.Example.COM".into(),
                }),
                "10 mail.example.com.",
            ),
            (
                DnsRecordType::SRV,
                DnsRecord::SRV(SRVRecord {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: "host.example.com".into(),
                }),
                "1 2 443 host.example.com.",
            ),
            (
                DnsRecordType::CAA,
                DnsRecord::CAA(CAARecord::Issue {
                    issuer_critical: false,
                    name: Some("letsencrypt.org".into()),
                    options: vec![KeyValue {
                        key: "policy".into(),
                        value: "ev".into(),
                    }],
                }),
                "0 issue \"letsencrypt.org; policy=ev\"",
            ),
            (
                DnsRecordType::TLSA,
                DnsRecord::TLSA(TLSARecord {
                    cert_usage: TlsaCertUsage::DaneEe,
                    selector: TlsaSelector::Spki,
                    matching: TlsaMatching::Sha256,
                    cert_data: vec![0xaa, 0xbb],
                }),
                "3 1 1 aabb",
            ),
        ];
        let updater = provider(&server);
        for (typ, record, rdata) in cases {
            let add = server
                .mock("POST", "/domains/example.com/rows")
                .match_body(Matcher::Json(
                    json!({"name":"x", "ttl":300, "type":typ.as_str(), "rdata":rdata}),
                ))
                .with_body(response(Value::Null))
                .create();
            updater
                .add_to_rrset("x.example.com", typ, 300, vec![record], "example.com")
                .await
                .unwrap();
            add.assert();
        }
        committed.assert();
    }

    #[tokio::test]
    async fn undotted_mx_and_srv_targets_match_dotted_requests() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(
            &mut server,
            json!([
                row(1, "x", "MX", "10 MAIL.example.com", 300),
                row(2, "x", "SRV", "1 2 443 HOST.example.com", 300)
            ]),
        );
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .expect(0)
            .create();
        let del_mx = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .expect(0)
            .create();
        let del_srv = server
            .mock("DELETE", "/domains/example.com/rows/2")
            .expect(0)
            .create();
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .expect(2)
            .create();
        let updater = provider(&server);
        for record in [
            DnsRecord::MX(MXRecord {
                priority: 10,
                exchange: "mail.example.com.".into(),
            }),
            DnsRecord::SRV(SRVRecord {
                priority: 1,
                weight: 2,
                port: 443,
                target: "host.example.com.".into(),
            }),
        ] {
            updater
                .set_rrset(
                    "x.example.com",
                    record.as_type(),
                    300,
                    vec![record],
                    "example.com",
                )
                .await
                .unwrap();
        }
        add.assert();
        del_mx.assert();
        del_srv.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn long_txt_is_sent_and_listed_as_raw_text() {
        let text = format!("{} \"quoted\" \\tail", "a".repeat(300));
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let listed = rows(&mut server, json!([]));
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .match_body(Matcher::Json(
                json!({"name":"x", "ttl":300, "type":"TXT", "rdata":text}),
            ))
            .with_body(response(Value::Null))
            .create();
        let committed = commit(&mut server);
        let updater = provider(&server);
        updater
            .add_to_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                300,
                vec![DnsRecord::TXT(text.clone())],
                "example.com",
            )
            .await
            .unwrap();
        add.assert();
        committed.assert();
        drop(listed);
        let _rows = rows(&mut server, json!([row(1, "x", "TXT", &text, 300)]));
        assert_eq!(
            updater
                .list_rrset("x.example.com", DnsRecordType::TXT, "example.com")
                .await
                .unwrap(),
            vec![DnsRecord::TXT(text)]
        );
    }

    #[tokio::test]
    async fn invalid_ttl_does_not_delete_existing_records() {
        let server = mockito::Server::new_async().await;
        let updater = provider(&server);
        let err = updater
            .set_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                0,
                vec![DnsRecord::TXT("x".into())],
                "example.com",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Api(message) if message.contains("TTL")));
    }

    #[tokio::test]
    async fn incomplete_page_is_an_error_and_auth_errors_propagate() {
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock("GET", "/domains")
            .match_query(Matcher::UrlEncoded("page".into(), "1".into()))
            .with_body(response(
                json!({"domain":[{"name":"example.com"}],"total":2}),
            ))
            .create();
        let second = server
            .mock("GET", "/domains")
            .match_query(Matcher::UrlEncoded("page".into(), "2".into()))
            .with_body(response(json!({"domain":[],"total":2})))
            .create();
        let updater = provider(&server);
        assert!(matches!(
            updater
                .list_rrset("example.com", DnsRecordType::A, "example.com")
                .await,
            Err(Error::Response(_))
        ));
        first.assert();
        second.assert();
        drop(first);
        drop(second);
        let unauthorized = server
            .mock("GET", "/domains")
            .match_query(Matcher::Any)
            .with_status(401)
            .create();
        assert!(matches!(
            updater
                .list_rrset("example.com", DnsRecordType::A, "example.com")
                .await,
            Err(Error::Unauthorized)
        ));
        unauthorized.assert();
    }

    #[tokio::test]
    async fn failed_replacement_after_deletion_does_not_commit() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([row(1, "x", "TXT", "old", 300)]));
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .with_body(response(Value::Null))
            .create();
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .with_status(400)
            .with_body(
                json!({"code":"2314", "msg":"invalid rdata", "request_id":"failed-id"}).to_string(),
            )
            .create();
        let commit = server
            .mock("POST", "/domains/example.com/commit")
            .expect(0)
            .create();
        let updater = provider(&server);
        let err = updater
            .set_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                300,
                vec![DnsRecord::TXT("new".into())],
                "example.com",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Api(message) if message.contains("2314")));
        delete.assert();
        add.assert();
        commit.assert();
    }

    #[tokio::test]
    async fn failed_deletion_prevents_creation_and_commit() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([row(1, "x", "TXT", "old", 300)]));
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .with_status(409)
            .with_body("locked")
            .create();
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .expect(0)
            .create();
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .expect(0)
            .create();
        assert!(
            provider(&server)
                .set_rrset(
                    "x.example.com",
                    DnsRecordType::TXT,
                    300,
                    vec![DnsRecord::TXT("new".into())],
                    "example.com"
                )
                .await
                .is_err()
        );
        delete.assert();
        add.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn pagination_zone_walk_and_record_filtering() {
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock("GET", "/domains")
            .match_query(Matcher::UrlEncoded("page".into(), "1".into()))
            .with_body(response(
                json!({"domain":[{"name":"example.com"}],"total":2}),
            ))
            .create();
        let second = server
            .mock("GET", "/domains")
            .match_query(Matcher::UrlEncoded("page".into(), "2".into()))
            .with_body(response(
                json!({"domain":[{"name":"sub.example.com"}],"total":2}),
            ))
            .create();
        let page1 = server
            .mock("GET", "/domains/sub.example.com/rows")
            .match_query(Matcher::UrlEncoded("page".into(), "1".into()))
            .with_body(response(
                json!({"row":[row(1,"x","TXT","a",300)], "total":2}),
            ))
            .create();
        let page2 = server
            .mock("GET", "/domains/sub.example.com/rows")
            .match_query(Matcher::UrlEncoded("page".into(), "2".into()))
            .with_body(response(
                json!({"row":[row(2,"x","TXT","b",300)], "total":2}),
            ))
            .create();
        let updater = provider(&server);
        let records = updater
            .list_rrset(
                "x.sub.example.com.",
                DnsRecordType::TXT,
                "child.sub.example.com",
            )
            .await
            .unwrap();
        assert_eq!(
            records,
            vec![DnsRecord::TXT("a".into()), DnsRecord::TXT("b".into())]
        );
        first.assert();
        second.assert();
        page1.assert();
        page2.assert();
    }

    #[tokio::test]
    async fn api_errors_and_commit_recovery() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([row(1, "www", "TXT", "token", 300)]));
        let bad = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(json!({"code":"3305", "msg":"locked", "request_id":"failed-id"}).to_string())
            .expect(1)
            .create();
        let updater = provider(&server);
        let err = updater
            .add_to_rrset(
                "www.example.com",
                DnsRecordType::TXT,
                300,
                vec![DnsRecord::TXT("token".into())],
                "example.com",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Api(s) if s.contains("3305") && s.contains("failed-id")));
        bad.assert();
        drop(bad);
        let success = commit(&mut server);
        updater
            .add_to_rrset(
                "www.example.com",
                DnsRecordType::TXT,
                300,
                vec![DnsRecord::TXT("token".into())],
                "example.com",
            )
            .await
            .unwrap();
        success.assert();
    }

    #[tokio::test]
    async fn matching_set_and_absent_removal_still_commit() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(&mut server, json!([row(1, "x", "TXT", "present", 300)]));
        let add = server
            .mock("POST", "/domains/example.com/rows")
            .expect(0)
            .create();
        let delete = server
            .mock("DELETE", "/domains/example.com/rows/1")
            .expect(0)
            .create();
        let committed = server
            .mock("POST", "/domains/example.com/commit")
            .with_body(response(Value::Null))
            .expect(2)
            .create();
        let updater = provider(&server);
        updater
            .set_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                300,
                vec![DnsRecord::TXT("present".into())],
                "example.com",
            )
            .await
            .unwrap();
        updater
            .remove_from_rrset(
                "x.example.com",
                DnsRecordType::TXT,
                vec![DnsRecord::TXT("absent".into())],
                "example.com",
            )
            .await
            .unwrap();
        add.assert();
        delete.assert();
        committed.assert();
    }

    #[tokio::test]
    async fn list_record_types() {
        let mut server = mockito::Server::new_async().await;
        let _zone = zones(&mut server);
        let _rows = rows(
            &mut server,
            json!([
                row(1, "x", "A", "192.0.2.1", 300),
                row(2, "x", "AAAA", "2001:db8::1", 300),
                row(3, "x", "CNAME", "target.example.com.", 300),
                row(4, "x", "NS", "ns.example.com.", 300),
                row(5, "x", "MX", "10 mail.example.com", 300),
                row(6, "x", "TXT", "a \"quoted\" value", 300),
                row(7, "x", "SRV", "1 2 443 target.example.com", 300),
                row(8, "x", "TLSA", "3 1 1 aabb", 300),
                row(
                    9,
                    "x",
                    "CAA",
                    "128 issue \"letsencrypt.org; policy=ev\"",
                    300
                )
            ]),
        );
        let updater = provider(&server);
        let cases = [
            (DnsRecordType::A, DnsRecord::A("192.0.2.1".parse().unwrap())),
            (
                DnsRecordType::AAAA,
                DnsRecord::AAAA("2001:db8::1".parse().unwrap()),
            ),
            (
                DnsRecordType::CNAME,
                DnsRecord::CNAME("target.example.com".into()),
            ),
            (DnsRecordType::NS, DnsRecord::NS("ns.example.com".into())),
            (
                DnsRecordType::MX,
                DnsRecord::MX(MXRecord {
                    priority: 10,
                    exchange: "mail.example.com".into(),
                }),
            ),
            (
                DnsRecordType::TXT,
                DnsRecord::TXT("a \"quoted\" value".into()),
            ),
            (
                DnsRecordType::SRV,
                DnsRecord::SRV(SRVRecord {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: "target.example.com".into(),
                }),
            ),
            (
                DnsRecordType::TLSA,
                DnsRecord::TLSA(TLSARecord {
                    cert_usage: TlsaCertUsage::DaneEe,
                    selector: TlsaSelector::Spki,
                    matching: TlsaMatching::Sha256,
                    cert_data: vec![0xaa, 0xbb],
                }),
            ),
            (
                DnsRecordType::CAA,
                DnsRecord::CAA(CAARecord::Issue {
                    issuer_critical: true,
                    name: Some("letsencrypt.org".into()),
                    options: vec![KeyValue {
                        key: "policy".into(),
                        value: "ev".into(),
                    }],
                }),
            ),
        ];
        for (typ, expected) in cases {
            assert_eq!(
                updater
                    .list_rrset("x.example.com", typ, "example.com")
                    .await
                    .unwrap(),
                vec![expected]
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires read-only WEDOS_API_KEY and WEDOS_ZONE"]
    async fn live_wedos_read_only() {
        let token = std::env::var("WEDOS_API_KEY").unwrap();
        let zone = std::env::var("WEDOS_ZONE").unwrap();
        let updater = DnsUpdater::new_wedos(token, None).unwrap();
        for record_type in [
            DnsRecordType::A,
            DnsRecordType::AAAA,
            DnsRecordType::MX,
            DnsRecordType::TXT,
            DnsRecordType::SRV,
        ] {
            let records = updater.list_rrset(&zone, record_type, &zone).await.unwrap();
            assert!(records.iter().all(|record| record.as_type() == record_type));
        }
    }

    #[tokio::test]
    #[ignore = "requires WEDOS_API_KEY and WEDOS_ZONE; modifies and commits the DNS zone"]
    async fn live_wedos() {
        let token = std::env::var("WEDOS_API_KEY").unwrap();
        let zone = std::env::var("WEDOS_ZONE")
            .unwrap()
            .trim_end_matches('.')
            .to_string();
        let label = std::env::var("WEDOS_TEST_LABEL").unwrap_or_else(|_| {
            format!(
                "dns-update-test-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )
        });
        assert!(
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "WEDOS_TEST_LABEL must be one DNS label"
        );
        let name = format!("{label}.{zone}");
        let updater = DnsUpdater::new_wedos(&token, None).unwrap();
        let record = DnsRecord::TXT(label);
        assert!(
            updater
                .list_rrset(&name, DnsRecordType::TXT, &zone)
                .await
                .unwrap()
                .is_empty(),
            "test owner already has TXT records"
        );
        check_live_zone("https://api.wedos.com/v2/dns", &token, &zone)
            .await
            .unwrap_or_else(|err| panic!("live test preflight failed: {err}"));
        let added = updater
            .add_to_rrset(&name, DnsRecordType::TXT, 300, vec![record.clone()], &zone)
            .await;
        let listed = updater.list_rrset(&name, DnsRecordType::TXT, &zone).await;
        if added.is_ok()
            || listed
                .as_ref()
                .map_or(true, |records| records.contains(&record))
        {
            updater
                .remove_from_rrset(&name, DnsRecordType::TXT, vec![record.clone()], &zone)
                .await
                .unwrap_or_else(|err| panic!("cleanup failed for {name}: {err}"));
        }
        added.unwrap_or_else(|err| panic!("add failed for {name}: {err}"));
        assert!(listed.unwrap().contains(&record));
        assert!(
            !updater
                .list_rrset(&name, DnsRecordType::TXT, &zone)
                .await
                .unwrap()
                .contains(&record)
        );
    }
}
