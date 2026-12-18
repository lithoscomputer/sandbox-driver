//! Public contract tests. Fixtures assert behavior at persisted/serialized
//! boundaries, not complete serialized shape snapshots.

use std::collections::BTreeSet;

use sandbox_driver::{
    AccessScope, CapabilitySet, Descriptor, Durability, Error, MutationOutcome, NamespaceId,
    NetworkPolicy, PluginTrust, PortSupport, ProviderEntry, ProviderSchemas, Resources, SandboxRef,
    SandboxSpec, SandboxState, Source, Status, TimerCapability, legacy,
};
use serde_json::{Value, json};

fn reference() -> SandboxRef {
    serde_json::from_value(json!({
        "provider": "production", "namespace": "daytona:org-original", "id": "sb-123"
    }))
    .expect("valid saved reference")
}

fn workload() -> Value {
    json!({
        "source": {"image": "ubuntu:24.04"},
        "env": {"TOKEN": "workload-secret"},
        "resources": {"cpu_cores": 2, "memory_mb": 4096},
        "network": {"mode": "block"},
        "services": {
            "postgres": {
                "image": "postgres:16", "credential": "registry-production",
                "env": {"PASSWORD": "service-secret"}, "ports": [5432],
                "ready": {
                    "command": ["pg_isready"], "interval_ms": 2000,
                    "timeout_ms": 1000, "deadline_ms": 60000, "retries": 30
                }
            }
        },
        "container": {"init": true, "privileged": false, "shm_size_mb": 64},
        "provider_config": {"vendor-option": "opaque-secret"}
    })
}

/// The readiness check of the fixture's one service.
fn ready(workload: &mut Value) -> &mut Value {
    &mut workload["services"]["postgres"]["ready"]
}

#[test]
fn saved_reference_does_not_depend_on_the_environment_catalog() {
    let saved = serde_json::to_string(&reference()).expect("reference serializes");
    let restored: SandboxRef = serde_json::from_str(&saved).expect("no environment lookup");
    assert_eq!(restored, reference());
    assert_eq!(restored.provider.as_str(), "production");
    assert!(!saved.contains("environment"));
}

#[test]
fn reference_checks_observed_namespace_before_a_caller_dispatches() {
    let saved = reference();
    saved
        .check_namespace(&saved.namespace)
        .expect("same domain");
    let different = NamespaceId::try_new("daytona:org-replacement").expect("valid namespace");
    assert!(matches!(
        saved.check_namespace(&different),
        Err(Error::NamespaceMismatch { expected, actual })
            if expected == saved.namespace && actual == different
    ));
}

#[test]
fn saved_ids_are_validated_and_legacy_environment_refs_are_not_inferred() {
    for field in ["provider", "namespace", "id"] {
        for invalid in ["", "contains space", "contains\nnewline"] {
            let mut value = serde_json::to_value(reference()).expect("reference serializes");
            value[field] = json!(invalid);
            assert!(serde_json::from_value::<SandboxRef>(value).is_err());
        }
    }
    assert!(
        serde_json::from_value::<SandboxRef>(json!({
            "environment": "build", "namespace": "old", "id": "sb-123"
        }))
        .is_err()
    );
}

#[test]
fn portable_workload_survives_serialization_without_provider_recipes() {
    let spec: SandboxSpec = serde_json::from_value(workload()).expect("portable spec");
    spec.validate().expect("portable invariants");
    let back: SandboxSpec = serde_json::from_value(serde_json::to_value(&spec).expect("serialize"))
        .expect("deserialize");
    assert_eq!(back.source, Source::Image("ubuntu:24.04".into()));
    assert_eq!(
        back.services["postgres"].credential.as_deref(),
        Some("registry-production")
    );
    assert_eq!(back.services["postgres"].ports[0].get(), 5432);
    assert_eq!(
        back.container.expect("container options").privileged,
        Some(false)
    );
    assert_eq!(back.resources.memory_mb.expect("memory").get(), 4096);
    assert_eq!(back.env["TOKEN"], "workload-secret");
}

#[test]
fn absent_container_options_differ_from_an_explicit_false_request() {
    let spec = SandboxSpec::new(Source::Image("ubuntu:24.04".into()));
    assert!(spec.container.is_none());
    let specified: SandboxSpec = serde_json::from_value(json!({
        "source": {"image": "ubuntu:24.04"}, "container": {"init": false}
    }))
    .expect("explicit false decodes");
    assert_eq!(specified.container.expect("present").init, Some(false));
}

#[test]
fn request_typos_and_unsupported_target_selectors_are_not_dropped() {
    for path in [
        "/container/priviledged",
        "/resources/memory_gb",
        "/execution_target",
    ] {
        let mut value = workload();
        let (parent, key) = path.rsplit_once('/').expect("path has parent");
        value.pointer_mut(parent).expect("parent exists")[key] = json!("outer-runner");
        assert!(
            serde_json::from_value::<SandboxSpec>(value).is_err(),
            "{path}"
        );
    }
    let mut value = workload();
    ready(&mut value)["timeout"] = json!(1000);
    assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
}

#[test]
fn network_allow_lists_are_never_dropped_by_a_mode_that_ignores_them() {
    for network in [
        json!({"mode": "provider_default", "allow": ["10.0.0.0/8"]}),
        json!({"mode": "allow_all", "allow": ["10.0.0.0/8"]}),
        json!({"mode": "block", "allow": ["example.com"]}),
        json!({"mode": "cidr_allow_list"}),
        json!({"mode": "domain_allow_list"}),
        json!({"mode": "cidr_allow_list", "cidrs": ["10.0.0.0/8"]}),
        json!({"mode": "block", "egress": "none"}),
    ] {
        assert!(
            serde_json::from_value::<NetworkPolicy>(network.clone()).is_err(),
            "{network}"
        );
    }
    for (value, policy) in [
        (
            json!({"mode": "cidr_allow_list", "allow": ["10.0.0.0/8"]}),
            NetworkPolicy::CidrAllowList {
                cidrs: vec!["10.0.0.0/8".into()],
            },
        ),
        (
            json!({"mode": "domain_allow_list", "allow": ["example.com"]}),
            NetworkPolicy::DomainAllowList {
                domains: vec!["example.com".into()],
            },
        ),
    ] {
        let decoded: NetworkPolicy = serde_json::from_value(value).expect("allow-list decodes");
        assert_eq!(decoded, policy);
        let round_trip = serde_json::to_value(&policy).expect("serializes");
        assert_eq!(round_trip["allow"][0], policy_entry(&policy));
        assert_eq!(
            serde_json::from_value::<NetworkPolicy>(round_trip).expect("restores"),
            policy
        );
    }
    assert_eq!(
        serde_json::to_value(NetworkPolicy::Block).expect("serializes"),
        json!({"mode": "block"})
    );
}

/// The first allow-list entry of a policy, for round-trip checks.
fn policy_entry(policy: &NetworkPolicy) -> &str {
    match policy {
        NetworkPolicy::CidrAllowList { cidrs: allow }
        | NetworkPolicy::DomainAllowList { domains: allow } => &allow[0],
        _ => unreachable!("only allow-list policies are checked"),
    }
}

#[test]
fn plugin_trust_never_skips_a_pinned_digest() {
    let digest = "AB".repeat(32);
    for entry in [
        json!({"plugin": "lima", "dev": true, "sha256": digest}),
        json!({"plugin": "lima", "sha256": "abc"}),
        json!({"plugin": "lima", "sha256": "g".repeat(64)}),
        json!({"plugin": "lima", "trust": {"mode": "development"}}),
    ] {
        assert!(
            serde_json::from_value::<ProviderEntry>(entry.clone()).is_err(),
            "{entry}"
        );
    }
    let pinned: ProviderEntry =
        serde_json::from_value(json!({"plugin": "lima", "sha256": digest})).expect("pinned");
    assert!(
        matches!(&pinned.trust, Some(PluginTrust::Sha256 { digest }) if digest.as_str() == "ab".repeat(32))
    );
    let encoded = serde_json::to_value(&pinned).expect("entry serializes");
    assert_eq!(encoded["sha256"], "ab".repeat(32));
    assert_eq!(encoded["dev"], false);
    let development: ProviderEntry =
        serde_json::from_value(json!({"plugin": "lima", "dev": true})).expect("development");
    assert_eq!(development.trust, Some(PluginTrust::Development));
    let unpinned: ProviderEntry =
        serde_json::from_value(json!({"plugin": "host"})).expect("built-in");
    assert_eq!(unpinned.trust, None);
}

#[test]
fn templates_spell_sizes_and_durations_once_and_providers_see_integers() {
    let spec: SandboxSpec = serde_json::from_value(json!({
        "source": {"image": "ubuntu:24.04"},
        "resources": {"cpu": 2, "memory": "4GB", "disk": "20GiB"},
        "timers": {"auto_stop": "60m", "ttl": "0s"}
    }))
    .expect("template spelling decodes");
    assert_eq!(spec.resources.cpu_cores.expect("cpu").get(), 2);
    assert_eq!(spec.resources.memory_mb.expect("memory").get(), 4096);
    assert_eq!(spec.resources.disk_mb.expect("disk").get(), 20480);
    assert_eq!(spec.timers.auto_stop_ms, Some(3_600_000));
    assert_eq!(spec.timers.ttl_ms, Some(0));
    let encoded = serde_json::to_value(&spec).expect("serializes");
    assert_eq!(encoded["resources"]["memory_mb"], 4096);
    assert_eq!(encoded["timers"]["auto_stop_ms"], 3_600_000);
    assert!(encoded["resources"].get("memory").is_none());
    let normalized: SandboxSpec = serde_json::from_value(encoded).expect("integer form decodes");
    assert_eq!(normalized.resources, spec.resources);
    assert_eq!(normalized.timers, spec.timers);
    for value in [
        json!({"source": {"image": "u"}, "resources": {"memory": "4"}}),
        json!({"source": {"image": "u"}, "resources": {"memory": "1.5GB"}}),
        json!({"source": {"image": "u"}, "resources": {"memory": "512KB"}}),
        json!({"source": {"image": "u"}, "resources": {"memory": "0GB"}}),
        json!({"source": {"image": "u"}, "resources": {"memory": "4GB", "memory_mb": 4096}}),
        json!({"source": {"image": "u"}, "timers": {"auto_stop": "60"}}),
        json!({"source": {"image": "u"}, "timers": {"auto_stop": -1}}),
    ] {
        assert!(
            serde_json::from_value::<SandboxSpec>(value.clone()).is_err(),
            "{value}"
        );
    }
}

#[test]
fn readiness_requires_finite_nonzero_budgets_and_a_valid_executable() {
    for field in ["interval_ms", "timeout_ms", "deadline_ms", "retries"] {
        let mut value = workload();
        ready(&mut value)[field] = json!(0);
        assert!(
            serde_json::from_value::<SandboxSpec>(value).is_err(),
            "{field}"
        );
        let mut value = workload();
        ready(&mut value)
            .as_object_mut()
            .expect("object")
            .remove(field);
        assert!(
            serde_json::from_value::<SandboxSpec>(value).is_err(),
            "missing {field}"
        );
    }
    for command in [json!([]), json!([""]), json!(["check", "arg\u{0}ument"])] {
        let mut value = workload();
        ready(&mut value)["command"] = command;
        let spec: SandboxSpec = serde_json::from_value(value).expect("raw DTO decodes");
        assert!(
            matches!(spec.validate(), Err(Error::InvalidSpec { path, .. })
            if path == "services.postgres.ready.command")
        );
    }
    for (budget, field) in [
        (
            json!({"timeout_ms": 5000, "deadline_ms": 1000}),
            "timeout_ms",
        ),
        (
            json!({"interval_ms": 60000, "deadline_ms": 60000, "retries": 2}),
            "interval_ms",
        ),
    ] {
        let mut value = workload();
        for (key, budget) in budget.as_object().expect("object") {
            ready(&mut value)[key] = budget.clone();
        }
        let spec: SandboxSpec = serde_json::from_value(value).expect("raw DTO decodes");
        assert!(
            matches!(spec.validate(), Err(Error::InvalidSpec { path, .. })
            if path == format!("services.postgres.ready.{field}")),
            "{field}"
        );
    }
    // A single attempt never waits, so its interval is irrelevant.
    let mut value = workload();
    ready(&mut value)["interval_ms"] = json!(60000);
    ready(&mut value)["retries"] = json!(1);
    let spec: SandboxSpec = serde_json::from_value(value).expect("raw DTO decodes");
    spec.validate().expect("single attempt fits the deadline");
}

#[test]
fn portable_validation_rejects_unsafe_or_empty_requests() {
    for value in [
        json!({"source": {"image": ""}}),
        json!({"source": {"image": "ubuntu:24.04"}, "network": {"mode": "cidr_allow_list", "allow": []}}),
        json!({"source": "host_directory", "workspace_ownership": "designated"}),
        json!({"source": {"image": "ubuntu:24.04"}, "workspace_ownership": "managed"}),
        json!({"source": {"image": "ubuntu:24.04"}, "services": {"bad name": {"image": "redis"}}}),
        json!({"source": {"image": "ubuntu:24.04"}, "services": {"DB": {"image": "redis"}, "db": {"image": "redis"}}}),
        json!({"source": {"image": "ubuntu:24.04"}, "name": ""}),
        json!({"source": {"image": "ubuntu:24.04"}, "user": ""}),
        json!({"source": {"image": "ubuntu:24.04"}, "credential": ""}),
        json!({"source": {"image": "ubuntu:24.04"}, "host_workspace": "", "working_directory": "/workspace"}),
        json!({"source": {"image": "ubuntu:24.04"}, "host_workspace": "/srv/checkout"}),
        json!({"source": {"image": "ubuntu:24.04"}, "host_workspace": "checkout", "working_directory": "/workspace"}),
        json!({"source": {"image": "ubuntu:24.04"}, "host_workspace": "/srv/checkout", "working_directory": "workspace"}),
        json!({"source": "host_directory", "host_workspace": "/srv/checkout", "working_directory": "/srv/run"}),
        json!({"source": {"image": "ubuntu:24.04"}, "env": {"": "value"}}),
        json!({"source": {"image": "ubuntu:24.04"}, "env": {"A=B": "value"}}),
        json!({"source": {"image": "ubuntu:24.04"}, "env": {"A\u{0}": "value"}}),
        json!({"source": {"image": "ubuntu:24.04"}, "env": {"A": "val\u{0}ue"}}),
        json!({"source": {"image": "ubuntu:24.04"}, "services": {"db": {"image": "redis", "env": {"A=B": "v"}}}}),
        json!({"source": {"image": "ubuntu:24.04"}, "container": {"capabilities_add": [""]}}),
        json!({"source": {"image": "ubuntu:24.04"}, "container": {"capabilities_drop": [" "]}}),
        json!({"source": {"image": "ubuntu:24.04"}, "container": {"dns": [""]}}),
        json!({"source": {"image": "ubuntu:24.04"}, "container": {"extra_hosts": {"db": ""}}}),
        json!({"source": {"image": "ubuntu:24.04"}, "container": {"platform": " "}}),
    ] {
        let spec: SandboxSpec = serde_json::from_value(value).expect("raw DTO");
        assert!(matches!(spec.validate(), Err(Error::InvalidSpec { .. })));
    }
    let mut invalid_port = workload();
    invalid_port["services"]["postgres"]["ports"] = json!([0]);
    assert!(serde_json::from_value::<SandboxSpec>(invalid_port).is_err());
}

#[test]
fn uncertain_errors_default_to_unknown_not_not_started_or_absence() {
    for code in ["unavailable", "transport", "stale"] {
        let error: Error = serde_json::from_value(json!({"code": code, "message": "lost reply"}))
            .expect("known error");
        assert!(matches!(
            error,
            Error::Unavailable {
                outcome: MutationOutcome::Unknown,
                ..
            } | Error::Transport {
                outcome: MutationOutcome::Unknown,
                ..
            } | Error::Stale {
                outcome: MutationOutcome::Unknown,
            }
        ));
    }
    let rejected: Error = serde_json::from_value(json!({
        "code": "transport", "message": "not admitted", "outcome": "not_started"
    }))
    .expect("explicit evidence");
    assert!(matches!(rejected, Error::Transport {
        outcome: MutationOutcome::NotStarted,
        ..
    }));
    assert!(serde_json::from_value::<Error>(json!({"code": "new_failure"})).is_err());
}

#[test]
fn credential_and_quota_refusals_are_distinct_from_outages() {
    for code in ["unauthenticated", "permission_denied", "resource_exhausted"] {
        let error: Error = serde_json::from_value(json!({"code": code, "message": "refused"}))
            .expect("known refusal");
        assert!(!matches!(error, Error::Unavailable { .. }), "{code}");
        let encoded = serde_json::to_value(&error).expect("error serializes");
        assert_eq!(encoded["code"], code);
    }
    let limited: Error = serde_json::from_value(json!({
        "code": "resource_exhausted", "message": "rate limited", "retry_after_ms": 1500
    }))
    .expect("rate limit");
    assert!(matches!(limited, Error::ResourceExhausted {
        retry_after_ms: Some(1500),
        ..
    }));
}

#[test]
fn incomplete_cleanup_preserves_known_ids_and_unknown_remainders() {
    for remaining in [
        json!([]),
        json!([{"kind": "helper_network", "id": "net-123"}]),
    ] {
        let error: Error = serde_json::from_value(json!({
            "code": "incomplete_cleanup", "message": "cleanup unconfirmed", "remaining": remaining
        }))
        .expect("cleanup failure");
        assert!(matches!(&error, Error::IncompleteCleanup { .. }));
        let encoded = serde_json::to_value(&error).expect("error serializes");
        assert_eq!(encoded["code"], "incomplete_cleanup");
        assert_eq!(encoded["remaining"], remaining);
        assert_eq!(
            serde_json::from_value::<Error>(encoded).expect("restores"),
            error
        );
    }
}

#[test]
fn connection_and_spec_schemas_are_separate_and_metadata_needs_no_namespace() {
    let schemas: ProviderSchemas = serde_json::from_value(json!({
        "kind": "example", "version": "1.0",
        "config_schema": {"type": "object", "required": ["endpoint"]},
        "spec_schema": {"type": "object", "required": ["zone"]},
        "secrets": ["API_KEY"]
    }))
    .expect("credential-free metadata");
    assert_eq!(schemas.config_schema["required"], json!(["endpoint"]));
    assert_eq!(
        schemas.spec_schema.expect("spec schema")["required"],
        json!(["zone"])
    );
    let caps: CapabilitySet = serde_json::from_value(json!({})).expect("omitted capabilities");
    assert!(!caps.services);
    assert!(!caps.containers);
    assert!(caps.container_fields.is_empty());
    assert!(caps.timers.is_empty());
    let caps: CapabilitySet =
        serde_json::from_value(json!({"timers": ["auto_stop"]})).expect("timer capabilities");
    assert_eq!(caps.timers, BTreeSet::from([TimerCapability::AutoStop]));
}

#[test]
fn descriptor_requires_runtime_identity_and_does_not_infer_shared_access_from_durability() {
    let value = json!({
        "schemas": {"kind": "example", "version": "1.0", "config_schema": {}},
        "namespace": {"id": "machine:original", "scope": "machine"},
        "isolation": "none", "durability": "machine", "access": "owner_process",
        "sources": ["host_directory"], "locality": {"host_address": null},
        "resources": [], "network": ["provider_default"],
        "ports": {"exposable": "none"}, "capabilities": {}
    });
    let descriptor: Descriptor = serde_json::from_value(value.clone()).expect("descriptor");
    assert_eq!(descriptor.durability, Durability::Machine);
    assert_eq!(descriptor.access, AccessScope::OwnerProcess);
    let mut missing = value.clone();
    missing.as_object_mut().expect("object").remove("namespace");
    assert!(serde_json::from_value::<Descriptor>(missing).is_err());
    let mut empty = value.clone();
    empty["namespace"]["id"] = json!("");
    assert!(serde_json::from_value::<Descriptor>(empty).is_err());
    let mut unknown = value.clone();
    unknown["capabilities"]["container_fields"] = json!(["future_option"]);
    assert!(serde_json::from_value::<Descriptor>(unknown).is_err());
    let mut zero_port = value.clone();
    zero_port["ports"] = json!({"exposable": "selected", "ports": [8080, 0]});
    assert!(serde_json::from_value::<Descriptor>(zero_port).is_err());
    let mut selected = value;
    selected["ports"] = json!({"exposable": "selected", "ports": [8080, 3000, 8080]});
    let descriptor: Descriptor = serde_json::from_value(selected).expect("selected ports");
    let PortSupport::Selected(ports) = descriptor.ports else {
        panic!("expected selected ports");
    };
    assert_eq!(ports.iter().map(|port| port.get()).collect::<Vec<_>>(), [
        3000, 8080
    ]);
}

#[test]
fn environment_inheritance_distinguishes_default_from_explicitly_empty() {
    let entry: ProviderEntry = serde_json::from_value(json!({"plugin": "host"})).expect("entry");
    assert!(entry.inherit_env.is_none());
    let entry: ProviderEntry = serde_json::from_value(json!({
        "plugin": "host", "inherit_env": []
    }))
    .expect("empty inheritance");
    assert_eq!(entry.inherit_env, Some(vec![]));
    assert!(
        serde_json::from_value::<ProviderEntry>(json!({
            "plugin": "host", "spec": {"source": "host_directory"}
        }))
        .is_err()
    );
}

#[test]
fn status_unknown_state_is_not_deleted_and_service_addresses_are_workload_relative() {
    let status: Status = serde_json::from_value(json!({
        "reference": reference(), "state": "future_transition",
        "services": {"postgres": {"host": "postgres", "ports": {"5432": 15432}}}
    }))
    .expect("future status decodes conservatively");
    assert_eq!(status.state, SandboxState::Unknown);
    assert_eq!(status.services["postgres"].ports[&5432], 15432);
    assert_eq!(status.services["postgres"].host, "postgres");
    assert_eq!(status.resources, Resources::default());
    assert!(status.image.is_none() && status.web_url.is_none());
    let reported: Status = serde_json::from_value(json!({
        "reference": reference(), "state": "unavailable",
        "image": "ubuntu:24.04", "resources": {"memory_mb": 8192},
        "network": {"mode": "block"}, "web_url": "https://console.example/sb-123"
    }))
    .expect("reported facts decode");
    assert_eq!(reported.state, SandboxState::Unavailable);
    assert_eq!(
        reported.resources.memory_mb.expect("rounded up").get(),
        8192
    );
    assert_eq!(reported.network, Some(NetworkPolicy::Block));
}

#[test]
fn debug_output_redacts_launch_and_workload_secrets() {
    let entry: ProviderEntry = serde_json::from_value(json!({
        "plugin": "example", "config": {"credential": "config-secret"},
        "env": {"TOKEN": "launch-secret"}, "args": ["arg-secret"]
    }))
    .expect("entry");
    let debug = format!("{entry:?}");
    for secret in ["config-secret", "launch-secret", "arg-secret"] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("TOKEN"), "env keys stay visible: {debug}");
    let mut value = workload();
    value["name"] = json!("build-42");
    value["source"] = json!({"dockerfile": "FROM ubuntu\nARG dockerfile-secret"});
    ready(&mut value)["command"] = json!(["check", "command-secret"]);
    let spec: SandboxSpec = serde_json::from_value(value).expect("spec");
    let debug = format!("{spec:?}");
    for secret in [
        "workload-secret",
        "service-secret",
        "opaque-secret",
        "command-secret",
        "dockerfile-secret",
    ] {
        assert!(!debug.contains(secret), "{secret} leaked: {debug}");
    }
    for visible in [
        "build-42",
        "TOKEN",
        "PASSWORD",
        "postgres:16",
        "memory_mb",
        "Block",
    ] {
        assert!(debug.contains(visible), "{visible} hidden: {debug}");
    }
}

#[test]
fn legacy_and_contract_image_sources_are_not_interchangeable() {
    let old: legacy::SandboxSpec = serde_json::from_value(json!({
        "source": {"image": {"reference": "ubuntu:24.04"}},
        "provider_config": {"sidecars": []}
    }))
    .expect("v2 fixture still decodes");
    // Image sources are encoded differently, so neither DTO accepts the
    // other's. Each fixture holds only a source, isolating the encoding.
    let legacy_source = json!({"source": serde_json::to_value(&old).expect("serialize")["source"]});
    let error = serde_json::from_value::<SandboxSpec>(legacy_source)
        .expect_err("legacy image source is rejected");
    assert!(!error.to_string().contains("unknown field"), "{error}");
    let contract_source = json!({"source": {"image": "ubuntu:24.04"}});
    serde_json::from_value::<SandboxSpec>(contract_source.clone()).expect("contract source");
    assert!(serde_json::from_value::<legacy::SandboxSpec>(contract_source).is_err());
}
