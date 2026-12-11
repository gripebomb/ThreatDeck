use crate::config::TlsTrustStore;
use crate::db::Db;
use anyhow::{Context, Result};
use sentinel_enrichment::{
    CisaKevProvider, EnrichmentProvider, EnrichmentRequest, ProviderConfig, UrlHausProvider,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

pub struct EnrichmentWorker {
    providers: HashMap<String, Arc<dyn EnrichmentProvider>>,
}

pub async fn run_enrichment_once(
    db: &Db,
    cache_dir: &Path,
    limit: i64,
    tls_trust_store: TlsTrustStore,
) -> Result<usize> {
    let worker = EnrichmentWorker::from_cache_dir(cache_dir, tls_trust_store)?;
    worker.process_pending(db, limit).await
}

impl EnrichmentWorker {
    pub fn new(providers: Vec<Arc<dyn EnrichmentProvider>>) -> Self {
        let providers = providers
            .into_iter()
            .map(|provider| (provider.name().to_string(), provider))
            .collect();
        Self { providers }
    }

    pub fn from_cache_dir(cache_dir: &Path, tls_trust_store: TlsTrustStore) -> Result<Self> {
        let mut providers: Vec<Arc<dyn EnrichmentProvider>> = Vec::new();
        let cisa_kev_path = cache_dir.join("cisa-kev.json");
        if cisa_kev_path.exists() {
            providers.push(Arc::new(
                CisaKevProvider::from_json_file(&cisa_kev_path)
                    .with_context(|| format!("loading {}", cisa_kev_path.display()))?,
            ));
        }
        providers.push(Arc::new(UrlHausProvider::with_client(Arc::new(
            sentinel_enrichment::UreqUrlHausHttpClient::with_agent(crate::http::agent(
                tls_trust_store,
            )?),
        ))));
        Ok(Self::new(providers))
    }

    pub async fn process_pending(&self, db: &Db, limit: i64) -> Result<usize> {
        let mut notification_error =
            crate::notify::retry_pending_enrichment_notifications(db).err();
        let mut succeeded = 0;

        for _ in 0..limit.max(0) {
            // Claim one job at a time so each job's lease starts immediately
            // before its provider call. Claiming the whole batch up front lets
            // tail jobs' leases expire while earlier jobs are still running.
            let Some(job) = db.claim_next_enrichment_jobs(1)?.into_iter().next() else {
                break;
            };
            let Some(provider_record) = db.get_enrichment_provider(job.provider_id)? else {
                db.mark_enrichment_job_failed(job.id, "provider record not found", true)?;
                continue;
            };
            if !provider_record.enabled {
                db.mark_enrichment_job_failed(
                    job.id,
                    &format!("provider {} is disabled", provider_record.name),
                    false,
                )?;
                continue;
            }
            let Some(provider) = self.providers.get(&provider_record.name) else {
                db.mark_enrichment_job_failed(job.id, "provider not registered", true)?;
                continue;
            };
            let Some(indicator) = db.get_indicator(job.indicator_id)? else {
                db.mark_enrichment_job_failed(job.id, "indicator record not found", false)?;
                continue;
            };

            let config = provider_config_from_record(&provider_record);
            if let Some(rate_limit) = config.rate_limit_per_minute {
                if !db.try_acquire_enrichment_rate_limit(provider_record.id, rate_limit)? {
                    db.mark_enrichment_job_rate_limited(
                        job.id,
                        &format!(
                            "provider {} rate limit reached: {} request(s)/minute",
                            provider_record.name, rate_limit
                        ),
                    )?;
                    continue;
                }
            }

            let request = EnrichmentRequest {
                indicator_id: indicator.id,
                indicator_type: indicator.indicator_type,
                normalized_value: indicator.normalized_value,
                provider_name: provider_record.name.clone(),
            };

            match provider.enrich(&request, &config).await {
                Ok(result) => {
                    // Commit the retry marker with the result and completed job, before
                    // attempting notification work that might fail independently.
                    db.with_immediate_transaction(|| {
                        db.store_enrichment_result(indicator.id, provider_record.id, &result)
                            .with_context(|| {
                                format!("storing enrichment result for job {}", job.id)
                            })?;
                        db.mark_enrichment_job_succeeded(job.id)?;
                        db.mark_indicator_notification_pending(indicator.id)
                    })?;
                    succeeded += 1;
                    if let Err(error) =
                        crate::notify::enqueue_for_enriched_indicator(db, indicator.id)
                    {
                        notification_error.get_or_insert(error);
                    }
                }
                Err(err) => {
                    db.mark_enrichment_job_failed(job.id, &err.to_string(), true)?;
                }
            }
        }

        notification_error.map_or(Ok(succeeded), Err)
    }
}

fn provider_config_from_record(provider: &crate::db::EnrichmentProviderRecord) -> ProviderConfig {
    let mut config = provider
        .config_json
        .as_deref()
        .and_then(|json| serde_json::from_str::<ProviderConfig>(json).ok())
        .unwrap_or_default();
    config.enabled = provider.enabled;
    config.secret_ref = provider.secret_ref.clone();
    config.rate_limit_per_minute = provider.rate_limit_per_minute.map(|value| value as u32);
    config
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::db::{
        AlertCreate, Db, EnrichmentProviderCreate, FeedCreate, KeywordCreate, NotificationCreate,
    };
    use crate::notify::{enqueue_for_alerts, enqueue_for_enriched_indicator};
    use crate::types::{
        Alert, DeliveryTriggerKind, NotificationChannel, NotificationRouting, RoutingMatchMode,
    };
    use sentinel_enrichment::{EnrichmentResult, MockProvider, Reputation};
    use sentinel_ioc::{ExtractedIndicator, IndicatorType};
    use std::sync::Arc;

    fn memory_db() -> Db {
        Db::new_in_memory_for_tests()
    }

    pub(crate) fn cve_indicator() -> ExtractedIndicator {
        ExtractedIndicator {
            indicator_type: IndicatorType::Cve,
            value: "CVE-2025-12345".into(),
            normalized_value: "CVE-2025-12345".into(),
            source_field: "body".into(),
            start_offset: 0,
            end_offset: 14,
            surrounding_text: "CVE-2025-12345".into(),
            confidence_hint: Some(90),
        }
    }

    fn cve_indicator_with_value(value: &str) -> ExtractedIndicator {
        ExtractedIndicator {
            value: value.into(),
            normalized_value: value.into(),
            ..cve_indicator()
        }
    }

    fn routing_db() -> (Db, i64, i64) {
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let provider_id = db
            .list_enabled_enrichment_providers()
            .unwrap()
            .into_iter()
            .find(|provider| provider.name == "cisa-kev")
            .unwrap()
            .id;
        (db, indicator_id, provider_id)
    }

    pub(crate) fn linked_alert(db: &Db, indicator_id: i64, tagged: bool) -> Alert {
        let feed_id = db
            .create_feed(&FeedCreate {
                name: format!("CVE feed {tagged}"),
                url: format!("https://example.com/{tagged}"),
                enabled: true,
                interval_secs: 300,
                ..Default::default()
            })
            .unwrap();
        if tagged {
            let tag = db
                .list_tags()
                .unwrap()
                .into_iter()
                .find(|tag| tag.name == "Ransomware Gang")
                .unwrap();
            db.assign_tag_to_feed(feed_id, tag.id).unwrap();
        }
        let keyword_id = db
            .create_keyword(&KeywordCreate {
                pattern: if tagged { "CVE" } else { "CVE-2025" }.into(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let alert_id = db
            .create_alert(&AlertCreate {
                feed_id,
                keyword_id,
                content_snippet: cve_indicator().value,
                content_hash: format!("alert-{feed_id}"),
                ..Default::default()
            })
            .unwrap();
        db.link_indicator_to_alert(alert_id, indicator_id).unwrap();
        db.get_alert(alert_id).unwrap().unwrap()
    }

    fn add_route(db: &Db, name: &str, routing: NotificationRouting) -> i64 {
        db.create_notification(&NotificationCreate {
            name: name.into(),
            channel: NotificationChannel::Webhook,
            config_json: r#"{"url":"https://example.com/hook"}"#.into(),
            enabled: true,
            routing_json: Some(serde_json::to_string(&routing).unwrap()),
            ..Default::default()
        })
        .unwrap()
    }

    fn run_kev_job(db: &Db, indicator_id: i64, provider_id: i64) {
        db.queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        process_kev_job(db);
    }

    fn process_kev_job(db: &Db) {
        let provider =
            CisaKevProvider::from_json_str(r#"{"vulnerabilities":[{"cveID":"CVE-2025-12345"}]}"#)
                .unwrap();
        let worker = EnrichmentWorker::new(vec![Arc::new(provider)]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(runtime.block_on(worker.process_pending(db, 1)).unwrap(), 1);
    }

    #[test]
    fn invalid_routing_shapes_and_fields_fail_closed_at_both_stages_and_in_diagnostics() {
        let (db, indicator, provider) = routing_db();
        let alert = linked_alert(&db, indicator, false);
        for json in [
            r#"{"require_cisa_key":true}"#,
            r#"{"require_cisa_key":true,"require_cisa_kev":true}"#,
            "[]",
            r#"[[],[],[],[],[],false,null,[],[],"All"]"#,
            r#"[[],[],[],[],[],true,null,[],[],"All"]"#,
            "null",
        ] {
            let id = db
                .create_notification(&NotificationCreate {
                    name: "Mistyped route".into(),
                    channel: NotificationChannel::Webhook,
                    config_json: r#"{"url":"https://example.com/hook"}"#.into(),
                    enabled: true,
                    routing_json: Some(json.into()),
                    ..Default::default()
                })
                .unwrap();
            let config = db.get_notification(id).unwrap().unwrap();
            assert!(config.parsed_routing().is_err());
            assert!(crate::notify::diagnose_notification_routing(Some(json)).is_err());
            assert!(crate::notify::diagnose_notification_config(&config)
                .unwrap_err()
                .contains("Invalid routing JSON"));
        }
        assert_eq!(enqueue_for_alerts(&db, &[alert]).unwrap(), 0);
        run_kev_job(&db, indicator, provider);
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
        assert!(db
            .list_notification_deliveries(None, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn expired_kev_job_reactivates_and_delivers_once_for_the_new_alert() {
        let (db, indicator, provider) = routing_db();
        let channel = add_route(
            &db,
            "KEV",
            NotificationRouting {
                require_cisa_kev: true,
                ..Default::default()
            },
        );
        let first = linked_alert(&db, indicator, false);
        let job = db.queue_enrichment_job(indicator, provider, 25).unwrap();
        process_kev_job(&db);
        let status = || db.get_enrichment_job(job).unwrap().unwrap().status;
        assert_eq!(status(), "succeeded");
        assert_eq!(
            db.queue_enrichment_job(indicator, provider, 50).unwrap(),
            job
        );
        assert_eq!(status(), "succeeded");
        db.execute_batch_for_tests(
            "UPDATE enrichment_results SET expires_at = '2000-01-01 00:00:00'",
        );

        let second = linked_alert(&db, indicator, true);
        assert_eq!(
            enqueue_for_alerts(&db, std::slice::from_ref(&second)).unwrap(),
            0
        );
        assert_eq!(
            db.queue_enrichment_jobs_for_indicators(&[indicator])
                .unwrap(),
            [job]
        );
        assert_eq!(status(), "pending");
        process_kev_job(&db);
        assert_eq!(status(), "succeeded");
        assert!(db.has_fresh_enrichment_result(indicator, provider).unwrap());
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
        let rows = db.list_notification_deliveries(Some(channel), 10).unwrap();
        assert_eq!(rows.len(), 2);
        for alert in [first, second] {
            assert!(rows.iter().any(|row| row.alert_id == Some(alert.id)
                && row.trigger_kind == DeliveryTriggerKind::Enrichment));
        }
    }

    #[test]
    fn equal_fetch_times_select_only_the_newest_benign_result_for_routing() {
        let (db, indicator, provider) = routing_db();
        let alert = linked_alert(&db, indicator, false);
        add_route(
            &db,
            "Risk",
            NotificationRouting {
                min_risk_score: Some(90),
                ..Default::default()
            },
        );
        add_route(
            &db,
            "Reputation",
            NotificationRouting {
                reputations: vec!["Malicious".into()],
                ..Default::default()
            },
        );
        let mut result = EnrichmentResult {
            provider_name: "cisa-kev".into(),
            indicator_type: IndicatorType::Cve,
            normalized_value: cve_indicator().normalized_value,
            reputation: Reputation::Malicious,
            score: Some(95),
            verdict: None,
            summary: None,
            raw_json: serde_json::json!({}),
            expires_at: None,
        };
        db.store_enrichment_result(indicator, provider, &result)
            .unwrap();
        result.reputation = Reputation::Benign;
        result.score = Some(10);
        let latest = db
            .store_enrichment_result(indicator, provider, &result)
            .unwrap();
        db.execute_batch_for_tests(
            "UPDATE enrichment_results SET fetched_at = '2025-01-01 00:00:00'",
        );
        let single = db.get_latest_enrichment_results(indicator).unwrap();
        let batch = db
            .get_latest_enrichment_results_for_indicators(&[indicator])
            .unwrap();
        for records in [&single, &batch[&indicator]] {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].id, latest);
            assert_eq!(records[0].reputation.as_deref(), Some("Benign"));
            assert_eq!(records[0].score, Some(10));
        }
        assert_eq!(enqueue_for_alerts(&db, &[alert]).unwrap(), 0);
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
    }

    #[test]
    fn failed_stage_two_enqueue_retries_without_repeating_provider_work() {
        use sentinel_enrichment::EnrichmentError;
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        type ProviderFuture<'a> =
            Pin<Box<dyn Future<Output = Result<EnrichmentResult, EnrichmentError>> + Send + 'a>>;

        struct CountingProvider {
            inner: MockProvider,
            calls: Arc<AtomicUsize>,
        }

        impl EnrichmentProvider for CountingProvider {
            fn name(&self) -> &str {
                self.inner.name()
            }

            fn supported_types(&self) -> &[IndicatorType] {
                self.inner.supported_types()
            }

            fn enrich<'s, 'r, 'c, 'a>(
                &'s self,
                request: &'r EnrichmentRequest,
                config: &'c ProviderConfig,
            ) -> ProviderFuture<'a>
            where
                's: 'a,
                'r: 'a,
                'c: 'a,
                Self: 'a,
            {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner.enrich(request, config)
            }
        }

        let (db, indicator, provider) = routing_db();
        let alert = linked_alert(&db, indicator, false);
        let channel = add_route(
            &db,
            "KEV",
            NotificationRouting {
                require_cisa_kev: true,
                ..Default::default()
            },
        );
        let job = db.queue_enrichment_job(indicator, provider, 100).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let worker = EnrichmentWorker::new(vec![Arc::new(CountingProvider {
            inner: MockProvider::new("cisa-kev", vec![IndicatorType::Cve])
                .with_verdict("Known Exploited"),
            calls: calls.clone(),
        })]);
        db.execute_batch_for_tests(
            "CREATE TEMP TRIGGER reject_delivery BEFORE INSERT ON notification_deliveries
             BEGIN SELECT RAISE(ABORT, 'injected enqueue failure'); END;",
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let error = runtime
            .block_on(worker.process_pending(&db, 1))
            .unwrap_err();
        assert!(error.to_string().contains("injected enqueue failure"));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(db.has_fresh_enrichment_result(indicator, provider).unwrap());
        assert_eq!(
            db.get_enrichment_job(job).unwrap().unwrap().status,
            "succeeded"
        );
        assert_eq!(
            db.list_pending_notification_indicators().unwrap(),
            [indicator]
        );
        assert!(db
            .list_notification_deliveries(None, 10)
            .unwrap()
            .is_empty());

        // A failing indicator must not block retries for other indicators.
        let other = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-22222"))
            .unwrap();
        db.mark_indicator_notification_pending(indicator).unwrap();
        db.mark_indicator_notification_pending(other).unwrap();
        assert!(crate::notify::retry_pending_enrichment_notifications(&db).is_err());
        assert_eq!(
            db.list_pending_notification_indicators().unwrap(),
            [indicator]
        );
        db.execute_batch_for_tests("DROP TRIGGER reject_delivery");
        crate::notify::process_pending_deliveries(&db, 0, TlsTrustStore::Bundled).unwrap();
        assert!(db
            .list_pending_notification_indicators()
            .unwrap()
            .is_empty());
        let rows = db.list_notification_deliveries(Some(channel), 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].alert_id, Some(alert.id));
        assert_eq!(rows[0].trigger_kind, DeliveryTriggerKind::Enrichment);
        assert_eq!(runtime.block_on(worker.process_pending(&db, 1)).unwrap(), 0);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cisa_kev_job_enqueues_once_after_initial_alert_misses() {
        let (db, indicator, provider) = routing_db();
        let channel = add_route(
            &db,
            "KEV",
            NotificationRouting {
                require_cisa_kev: true,
                ..Default::default()
            },
        );
        let alert = linked_alert(&db, indicator, false);
        assert_eq!(
            enqueue_for_alerts(&db, std::slice::from_ref(&alert)).unwrap(),
            0
        );
        // A channel added after detection must not backfill on unrelated enrichment.
        add_route(&db, "All alerts", NotificationRouting::default());
        run_kev_job(&db, indicator, provider);
        let rows = db.list_notification_deliveries(None, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].notification_id, channel);
        assert_eq!(rows[0].alert_id, Some(alert.id));
        assert_eq!(rows[0].trigger_kind, DeliveryTriggerKind::Enrichment);
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
        assert_eq!(db.list_notification_deliveries(None, 10).unwrap().len(), 1);
    }

    #[test]
    fn any_route_preserves_tag_delivery_and_enqueues_untagged_alert_on_kev() {
        let (db, indicator, provider) = routing_db();
        let channel = add_route(
            &db,
            "Ransomware or KEV",
            NotificationRouting {
                require_cisa_kev: true,
                require_any_tags: vec!["Ransomware Gang".into()],
                match_mode: RoutingMatchMode::Any,
                ..Default::default()
            },
        );
        let tagged = linked_alert(&db, indicator, true);
        let untagged = linked_alert(&db, indicator, false);
        let tagged_id = tagged.id;
        let untagged_id = untagged.id;
        assert_eq!(enqueue_for_alerts(&db, &[tagged, untagged]).unwrap(), 1);
        let deliveries = || db.list_notification_deliveries(Some(channel), 10).unwrap();
        let initial = deliveries();
        assert_eq!(initial[0].alert_id, Some(tagged_id));
        assert_eq!(initial[0].trigger_kind, DeliveryTriggerKind::Alert);

        run_kev_job(&db, indicator, provider);
        let rows = deliveries();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| row.id == initial[0].id
            && row.alert_id == Some(tagged_id)
            && row.trigger_kind == DeliveryTriggerKind::Alert));
        assert!(rows.iter().any(|row| row.alert_id == Some(untagged_id)
            && row.trigger_kind == DeliveryTriggerKind::Enrichment));
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
    }

    #[test]
    fn expired_results_do_not_route_on_kev_reputation_or_historical_risk() {
        let (db, indicator, provider) = routing_db();
        let alert = linked_alert(&db, indicator, false);
        add_route(
            &db,
            "KEV",
            NotificationRouting {
                require_cisa_kev: true,
                ..Default::default()
            },
        );
        add_route(
            &db,
            "Reputation",
            NotificationRouting {
                reputations: vec!["Known Ransomware".into()],
                ..Default::default()
            },
        );
        add_route(
            &db,
            "Risk",
            NotificationRouting {
                min_risk_score: Some(90),
                ..Default::default()
            },
        );
        let mut result = EnrichmentResult {
            provider_name: "cisa-kev".into(),
            indicator_type: IndicatorType::Cve,
            normalized_value: cve_indicator().normalized_value,
            reputation: Reputation::KnownRansomware,
            score: Some(99),
            verdict: Some("Known Exploited".into()),
            summary: None,
            raw_json: serde_json::json!({}),
            expires_at: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
        };
        db.store_enrichment_result(indicator, provider, &result)
            .unwrap();
        assert_eq!(enqueue_for_alerts(&db, &[alert]).unwrap(), 0);

        // Fresh low-risk evidence does not reactivate the expired high-water mark.
        result.expires_at = None;
        result.score = Some(10);
        result.verdict = Some("Not Listed".into());
        result.reputation = Reputation::Benign;
        db.store_enrichment_result(indicator, provider, &result)
            .unwrap();
        assert_eq!(enqueue_for_enriched_indicator(&db, indicator).unwrap(), 0);
        assert!(db
            .list_notification_deliveries(None, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn worker_processes_pending_job_with_mock_provider() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "mock-kev".into(),
                provider_type: "mock".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        db.queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        let worker = EnrichmentWorker::new(vec![Arc::new(
            MockProvider::new("mock-kev", vec![IndicatorType::Cve])
                .with_reputation(Reputation::Malicious)
                .with_score(88),
        )]);

        let processed = runtime.block_on(worker.process_pending(&db, 5)).unwrap();

        assert_eq!(processed, 1);
        let job = db.claim_next_enrichment_jobs(5).unwrap();
        assert!(job.is_empty());
        let results = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].score, Some(88));
        assert_eq!(results[0].reputation.as_deref(), Some("Malicious"));
    }

    #[test]
    fn worker_marks_job_retrying_when_provider_is_missing() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "missing-provider".into(),
                provider_type: "mock".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        let job_id = db
            .queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        let worker = EnrichmentWorker::new(Vec::new());

        let processed = runtime.block_on(worker.process_pending(&db, 5)).unwrap();

        assert_eq!(processed, 0);
        let job = db.get_enrichment_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "retrying");
        assert_eq!(job.attempt_count, 1);
        assert!(job
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("provider not registered"));
    }

    #[test]
    fn worker_reschedules_jobs_over_provider_rate_limit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let first_indicator_id = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-11111"))
            .unwrap();
        let second_indicator_id = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-22222"))
            .unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "mock-limited".into(),
                provider_type: "mock".into(),
                enabled: true,
                rate_limit_per_minute: Some(1),
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        db.queue_enrichment_job(first_indicator_id, provider_id, 100)
            .unwrap();
        let second_job_id = db
            .queue_enrichment_job(second_indicator_id, provider_id, 100)
            .unwrap();
        let worker = EnrichmentWorker::new(vec![Arc::new(
            MockProvider::new("mock-limited", vec![IndicatorType::Cve])
                .with_reputation(Reputation::Malicious),
        )]);

        let processed = runtime.block_on(worker.process_pending(&db, 5)).unwrap();

        assert_eq!(processed, 1);
        let second_job = db.get_enrichment_job(second_job_id).unwrap().unwrap();
        assert_eq!(second_job.status, "rate_limited");
        assert_eq!(second_job.attempt_count, 0);
        assert!(second_job
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("rate limit reached"));
    }

    #[test]
    fn worker_rate_limit_is_persisted_across_process_pending_calls() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();

        let first_indicator_id = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-33333"))
            .unwrap();
        let second_indicator_id = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-44444"))
            .unwrap();
        let third_indicator_id = db
            .upsert_indicator(&cve_indicator_with_value("CVE-2025-55555"))
            .unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "mock-persisted-limit".into(),
                provider_type: "mock".into(),
                enabled: true,
                rate_limit_per_minute: Some(1),
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        let first_job_id = db
            .queue_enrichment_job(first_indicator_id, provider_id, 100)
            .unwrap();
        let second_job_id = db
            .queue_enrichment_job(second_indicator_id, provider_id, 100)
            .unwrap();
        let worker = EnrichmentWorker::new(vec![Arc::new(
            MockProvider::new("mock-persisted-limit", vec![IndicatorType::Cve])
                .with_reputation(Reputation::Malicious),
        )]);

        let first = runtime.block_on(worker.process_pending(&db, 5)).unwrap();
        assert_eq!(first, 1);
        assert_eq!(
            db.get_enrichment_job(first_job_id).unwrap().unwrap().status,
            "succeeded"
        );
        assert_eq!(
            db.get_enrichment_job(second_job_id)
                .unwrap()
                .unwrap()
                .status,
            "rate_limited"
        );

        // The global minute window is persisted: even a brand-new job queued
        // after the first invocation is still rate-limited.
        let third_job_id = db
            .queue_enrichment_job(third_indicator_id, provider_id, 100)
            .unwrap();
        let second = runtime.block_on(worker.process_pending(&db, 5)).unwrap();
        assert_eq!(second, 0);
        assert_eq!(
            db.get_enrichment_job(third_job_id).unwrap().unwrap().status,
            "rate_limited"
        );
    }

    #[test]
    fn concurrent_workers_share_persisted_rate_limit() {
        let dir = std::env::temp_dir().join(format!(
            "threatdeck-enrichment-concurrent-{}",
            std::process::id()
        ));
        let path = dir.join("shared.db");
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));

        // Seed a single provider (rate-limit 1) and two queued jobs from one
        // connection before the workers race on independent connections.
        {
            let db = Db::open(&path).unwrap();
            db.init_schema().unwrap();
            let first_indicator_id = db
                .upsert_indicator(&cve_indicator_with_value("CVE-2025-66666"))
                .unwrap();
            let second_indicator_id = db
                .upsert_indicator(&cve_indicator_with_value("CVE-2025-77777"))
                .unwrap();
            let provider_id = db
                .create_enrichment_provider(&EnrichmentProviderCreate {
                    name: "mock-concurrent".into(),
                    provider_type: "mock".into(),
                    enabled: true,
                    rate_limit_per_minute: Some(1),
                    supports_types: vec![IndicatorType::Cve],
                    ..EnrichmentProviderCreate::default()
                })
                .unwrap();
            db.queue_enrichment_job(first_indicator_id, provider_id, 100)
                .unwrap();
            db.queue_enrichment_job(second_indicator_id, provider_id, 100)
                .unwrap();
        }

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let processed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let barrier = std::sync::Arc::clone(&barrier);
                let processed = std::sync::Arc::clone(&processed);
                let path = path.clone();
                std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let db = Db::open(&path).unwrap();
                    let worker = EnrichmentWorker::new(vec![Arc::new(
                        MockProvider::new("mock-concurrent", vec![IndicatorType::Cve])
                            .with_reputation(Reputation::Malicious),
                    )]);
                    barrier.wait();
                    let count = runtime.block_on(worker.process_pending(&db, 5)).unwrap();
                    processed.lock().unwrap().push(count);
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        let total = processed
            .lock()
            .unwrap()
            .iter()
            .fold(0usize, |acc, count| acc + *count);
        assert_eq!(total, 1, "exactly one provider request should be honored");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_skips_disabled_provider_without_storing_results() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "mock-disabled".into(),
                provider_type: "mock".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        let job_id = db
            .queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        db.set_enrichment_provider_enabled("mock-disabled", false)
            .unwrap();
        let worker = EnrichmentWorker::new(vec![Arc::new(
            MockProvider::new("mock-disabled", vec![IndicatorType::Cve])
                .with_reputation(Reputation::Malicious)
                .with_score(88),
        )]);

        let processed = runtime.block_on(worker.process_pending(&db, 5)).unwrap();

        assert_eq!(processed, 0);
        assert!(db
            .get_latest_enrichment_results(indicator_id)
            .unwrap()
            .is_empty());
        let job = db.get_enrichment_job(job_id).unwrap().unwrap();
        assert_eq!(job.status, "pending");
        assert_eq!(job.attempt_count, 0);
        assert!(job.error_message.is_none());
    }

    #[test]
    fn worker_loads_cisa_kev_provider_from_cache_dir() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = std::env::temp_dir().join(format!(
            "threatdeck-enrichment-cache-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join("cisa-kev.json"),
            r#"{
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-12345",
                        "vendorProject": "CacheVendor",
                        "product": "CacheProduct",
                        "vulnerabilityName": "Cached KEV",
                        "dueDate": "2025-06-01"
                    }
                ]
            }"#,
        )
        .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let provider_id = db
            .create_enrichment_provider(&EnrichmentProviderCreate {
                name: "cisa-kev".into(),
                provider_type: "cisa_kev".into(),
                enabled: true,
                supports_types: vec![IndicatorType::Cve],
                ..EnrichmentProviderCreate::default()
            })
            .unwrap();
        db.queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();
        let worker = EnrichmentWorker::from_cache_dir(&cache_dir, TlsTrustStore::Bundled).unwrap();

        let processed = runtime.block_on(worker.process_pending(&db, 5)).unwrap();

        assert_eq!(processed, 1);
        let results = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert_eq!(results[0].verdict.as_deref(), Some("Known Exploited"));
        assert!(results[0]
            .summary
            .as_deref()
            .unwrap_or_default()
            .contains("CacheVendor CacheProduct"));

        let _ = std::fs::remove_file(cache_dir.join("cisa-kev.json"));
        let _ = std::fs::remove_dir(cache_dir);
    }

    #[test]
    fn run_enrichment_once_processes_cached_cisa_kev_jobs() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cache_dir =
            std::env::temp_dir().join(format!("threatdeck-enrichment-once-{}", std::process::id()));
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            cache_dir.join("cisa-kev.json"),
            r#"{
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-12345",
                        "vendorProject": "OnceVendor",
                        "product": "OnceProduct",
                        "vulnerabilityName": "Once KEV",
                        "dueDate": "2025-06-01"
                    }
                ]
            }"#,
        )
        .unwrap();
        let db = memory_db();
        db.init_schema().unwrap();
        let indicator_id = db.upsert_indicator(&cve_indicator()).unwrap();
        let providers = db.list_enabled_enrichment_providers().unwrap();
        let provider_id = providers
            .iter()
            .find(|provider| provider.name == "cisa-kev")
            .unwrap()
            .id;
        db.queue_enrichment_job(indicator_id, provider_id, 100)
            .unwrap();

        let processed = runtime
            .block_on(run_enrichment_once(
                &db,
                &cache_dir,
                5,
                TlsTrustStore::Bundled,
            ))
            .unwrap();

        assert_eq!(processed, 1);
        let results = db.get_latest_enrichment_results(indicator_id).unwrap();
        assert_eq!(results.len(), 1);
        assert!(results[0]
            .summary
            .as_deref()
            .unwrap_or_default()
            .contains("OnceVendor OnceProduct"));

        let _ = std::fs::remove_file(cache_dir.join("cisa-kev.json"));
        let _ = std::fs::remove_dir(cache_dir);
    }
}
