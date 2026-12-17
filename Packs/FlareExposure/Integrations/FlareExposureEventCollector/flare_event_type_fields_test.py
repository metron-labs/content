import json

from FlareExposureEventCollector import (
    ALL_API_EVENT_TYPES,
    apply_event_type_fields,
    build_event,
    extract_listing,
)


def test_all_supported_event_types_are_registered():
    from FlareExposureEventCollector import SPEC_EVENT_TYPES

    assert len(SPEC_EVENT_TYPES) == 36
    assert set(SPEC_EVENT_TYPES).issubset(set(ALL_API_EVENT_TYPES))
    assert "listing" in ALL_API_EVENT_TYPES
    assert "lookalike" in ALL_API_EVENT_TYPES
    assert "lookalike_discovery" in ALL_API_EVENT_TYPES
    assert "forum_post" in ALL_API_EVENT_TYPES
    assert "leaked_credential" in ALL_API_EVENT_TYPES
    assert "domain_whois_rdap" in ALL_API_EVENT_TYPES
    assert "experimental" in ALL_API_EVENT_TYPES


def test_listing_extraction_maps_reference_fields():
    data = {
        "actor": {"id": "Elan Sel'Sabagno", "name": "Elan Sel'Sabagno"},
        "classification": {
            "classes": {
                "is_bypass": False,
                "is_carding": True,
                "is_cashout": False,
                "is_doc_fraud": False,
                "is_hacking": False,
                "is_ident_fraud": False,
                "is_misc_financial": False,
                "is_money_xfer": False,
                "is_phishing": False,
                "is_virt_currency": False,
            },
            "types": {
                "is_data": False,
                "is_guide": True,
                "is_hardware": False,
                "is_service": False,
                "is_software": False,
            },
        },
        "content": "Selling testbench data from testbench.qa.flared.io, retrieved on 2026-11-05.",
        "context": {"category_name": "Fraud"},
        "currency": "usd",
        "price": 1.0,
        "ship_from": ["Worldwide"],
        "ship_to": ["Core world"],
        "title": "TestBench market listing for 2026-11-05",
        "url": "https://example.onion/listing",
    }
    raw_feed = {
        "highlights": {"description": ["Selling testbench data from testbench.qa.flared.io, retrieved on 2026-11-05."]},
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "title": None,
    }
    fields = extract_listing(data, raw_feed)
    assert fields["flare_listing_title"] == "TestBench market listing for 2026-11-05"
    assert "Carding" in fields["flare_listing_classification"]
    assert "Guide" in fields["flare_listing_classification"]
    assert "Bypass" not in fields["flare_listing_classification"]
    assert fields["flare_listing_price"] == "1.0"
    assert fields["flare_listing_ship_from"] == "Worldwide"


def test_apply_event_type_fields_on_built_event():
    feed = {
        "metadata": {
            "uid": "listing/alphabet_market/testbench_listing_2026-11-05",
            "type": "listing",
            "severity": "high",
            "matched_at": "2026-11-05T00:09:00.264621Z",
            "estimated_created_at": "2026-11-05T00:00:00Z",
            "flare_url": "https://app.flare.io/#/listing/test",
        },
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "tenant_metadata": {"tags": [], "notes": None, "ignored_at": None, "remediated_at": None},
    }
    full_event = {
        "data": {
            "title": "TestBench market listing for 2026-11-05",
            "content": "Selling testbench data",
            "url": "https://example.onion",
            "currency": "usd",
            "price": 1.0,
            "classification": {"classes": {"is_carding": True}, "types": {"is_guide": True}},
        }
    }
    event = build_event("747671", feed, full_event, instance_tag="flare-dap-8")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    assert event["flare_listing_title"] == "TestBench market listing for 2026-11-05"
    assert str(event.get("event_data") or "").strip()
    assert json.loads(event["event_data"])["title"] == "TestBench market listing for 2026-11-05"


def test_dap_enrichment_maps_listing_typed_fields_to_cli_names():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    event = {
        "flare_issue_mode": "dap",
        "event_type": "listing",
        "flare_event_id": "evt-1",
        "flare_listing_title": "Listing title",
        "flare_listing_price": "9.99",
        "flare_listing_actor_name": "seller-1",
    }
    fields = dap_enrichment_custom_fields(event)
    assert fields["flarelistingtitle"] == "Listing title"
    assert fields["flarelistingprice"] == "9.99"
    assert fields["flarelistingactorname"] == "seller-1"
    assert "flarecredentialemails" not in fields


def test_dap_layout_and_typed_enrichment_field_specs_match_packaged_content():
    import json
    from pathlib import Path

    from FlareExposureEventCollector import DAP_TYPED_ENRICHMENT_FIELD_SPECS

    pack_dir = Path(__file__).resolve().parents[2]
    layout = json.loads((pack_dir / "Layouts/layoutscontainer-Flare_Event.json").read_text())
    core_section_ids = {s["i"] for s in layout["detailsV2"]["tabs"][1]["sections"]}
    assert {"flare-dap-overview", "flare-dap-identifier", "flare-dap-event", "flare-dap-metadata"} <= core_section_ids

    packaged_cli_names = {
        json.loads(path.read_text()).get("cliName")
        for path in (pack_dir / "IncidentFields").glob("incidentfield-Flare_*.json")
    }
    assert len(DAP_TYPED_ENRICHMENT_FIELD_SPECS) > 0
    for cli_name, event_key in DAP_TYPED_ENRICHMENT_FIELD_SPECS:
        assert cli_name in packaged_cli_names, f"Missing packaged incident field for {cli_name}"
        if event_key.startswith("flare_"):
            expected_cli = f"flare{event_key.removeprefix('flare_').replace('_', '')}"
            assert cli_name == expected_cli


def test_phase3_layout_incident_type_and_enrichment_parity():
    import ast
    import inspect
    from pathlib import Path

    from FlareExposureEventCollector import DAP_TYPED_ENRICHMENT_FIELD_SPECS, dap_enrichment_custom_fields

    pack_dir = Path(__file__).resolve().parents[2]

    # 1. Incident type links to Flare_Event layout without attaching any playbook.
    incident_type = json.loads((pack_dir / "IncidentTypes/incidenttype-Flare_Issue.json").read_text())
    assert incident_type["layout"] == "Flare_Event"
    assert incident_type["playbookId"] == ""

    # 2. Layout fields have no duplicates and match every enrichment field 1-to-1.
    layout = json.loads((pack_dir / "Layouts/layoutscontainer-Flare_Event.json").read_text())
    layout_fields = [
        item["fieldId"]
        for tab in layout["detailsV2"]["tabs"]
        for section in tab.get("sections", [])
        for item in section.get("items", [])
        if item.get("fieldId")
    ]
    assert len(layout_fields) == len(set(layout_fields)), "Duplicate fieldId in Flare_Event layout"

    src = inspect.getsource(dap_enrichment_custom_fields)
    tree = ast.parse(src)
    core_cli = [
        node.elts[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Tuple)
        and len(node.elts) == 2
        and all(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in node.elts)
    ]
    enrichment_cli = core_cli + [cli for cli, _ in DAP_TYPED_ENRICHMENT_FIELD_SPECS]
    assert len(enrichment_cli) == len(set(enrichment_cli)), "Duplicate cliName in dap_enrichment_custom_fields"
    assert set(enrichment_cli) == set(layout_fields)

    finding_tab = layout["detailsV2"]["tabs"][1]
    assert finding_tab["showEmptyFields"] is False
    section_ids = [s["i"] for s in finding_tab["sections"]]
    assert section_ids == [
        "flare-dap-overview",
        "flare-dap-identifier",
        "flare-dap-event",
        "flare-dap-metadata",
        "flare-dap-event-type-details",
    ]
    for sec in finding_tab["sections"]:
        assert "filters" not in sec
        assert "hideWhenEmpty" not in sec

    packaged_cli = {
        json.loads(path.read_text()).get("cliName")
        for path in (pack_dir / "IncidentFields").glob("incidentfield-Flare_*.json")
    }
    flare_layout_fields = {f for f in layout_fields if f.startswith("flare")}
    assert flare_layout_fields == packaged_cli


def test_phase3_leaked_credential_top_level_extraction_and_fallbacks():
    from FlareExposureEventCollector import (
        category_for_event_type,
        dap_enrichment_custom_fields,
        extract_credential,
    )

    assert category_for_event_type("leaked_credential") == "Leaked Credentials"

    # Top-level scalar/array credential fields + source/imported_at/password without features block.
    feed = {
        "metadata": {
            "uid": "leak/src/cred-1",
            "type": "leaked_credential",
            "severity": "high",
            "matched_at": "2026-11-05T00:00:00Z",
        },
        "identifiers": [{"id": 1, "name": "corp.example"}],
    }
    full_event = {
        "data": {
            "identity_name": "ada@corp.example",
            "email": "ada@corp.example",
            "emails": ["ada@corp.example", "backup@corp.example"],
            "username": "ada",
            "domain": "corp.example",
            "password": "masked-value",
            "imported_at": "2026-11-04T12:00:00Z",
            "source": {"id": "src-42", "name": "StealerLog"},
        }
    }
    event = build_event("747671", feed, full_event, instance_tag="prod")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    assert event["flare_category"] == "Leaked Credentials"
    assert event["email"] == "ada@corp.example"
    assert event["username"] == "ada"
    assert event["domain"] == "corp.example"

    extracted = extract_credential(full_event["data"], feed)
    assert extracted["flare_credential_emails"] == "ada@corp.example, backup@corp.example"
    assert extracted["flare_credential_usernames"] == "ada"
    assert extracted["flare_credential_domains"] == "corp.example"
    assert extracted["flare_credential_password"] == "masked-value"
    assert extracted["flare_credential_imported_at"] == "2026-11-04T12:00:00Z"
    assert extracted["flare_credential_source_id"] == "src-42"
    assert extracted["flare_credential_source_name"] == "StealerLog"

    fields = dap_enrichment_custom_fields(event)
    assert fields["flareexposurecategory"] == "Leaked Credentials"
    assert fields["flarecredentialemails"] == "ada@corp.example, backup@corp.example"
    assert fields["flarecredentialusernames"] == "ada"
    assert fields["flarecredentialdomains"] == "corp.example"
    assert fields["flarecredentialpassword"] == "masked-value"
    assert fields["flarecredentialimportedat"] == "2026-11-04T12:00:00Z"
    assert fields["flarecredentialsourceid"] == "src-42"
    assert fields["flarecredentialsourcename"] == "StealerLog"
    assert fields["flareidentityname"] == "ada@corp.example"

    # Fallbacks in dap_layout_field_raw when typed flare_* keys are absent.
    fallback_fields = dap_enrichment_custom_fields(
        {
            "flare_event_id": "evt-fb",
            "identity_name": "bob@corp.example",
            "emails": ["bob@corp.example"],
            "usernames": ["bob"],
            "domains": ["corp.example"],
        }
    )
    assert fallback_fields["flareidentityname"] == "bob@corp.example"
    assert fallback_fields["flarecredentialemails"] == "bob@corp.example"
    assert fallback_fields["flarecredentialusernames"] == "bob"
    assert fallback_fields["flarecredentialdomains"] == "corp.example"


def test_leaked_credential_populates_all_data_fields_and_works_without_fetch_full_event():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    # Full leaked_credential payload with fetch_full_event=false (data embedded on feed item).
    feed_with_data = {
        "metadata": {
            "uid": "leak/stealer/cred-99",
            "type": "leaked_credential",
            "severity": "critical",
            "matched_at": "2026-11-05T02:00:00Z",
            "flare_url": "https://app.flare.io/#/leak/stealer/cred-99",
        },
        "identifiers": [{"id": 77, "name": "corp.example"}],
        "highlights": {"description": ["Credential match for alice@corp.example"]},
        "data": {
            "identity_name": "alice@corp.example",
            "password": "P@ssw0rd!Example",
            "hash_type": "plaintext",
            "imported_at": "2026-11-04T23:59:00Z",
            "leaked_at": "2026-10-15T00:00:00Z",
            "url": "https://portal.corp.example/login",
            "context": {"category_name": "Stealer Logs"},
            "features": {
                "emails": ["alice@corp.example"],
                "usernames": ["alice"],
                "domains": ["corp.example"],
            },
            "source": {
                "id": "src-9001",
                "name": "RedLine Stealer Combo",
                "type": "stealer_log",
            },
        },
    }

    # Note: full_event={} simulates fetch_full_event=false.
    event = build_event("747671", feed_with_data, full_event={}, instance_tag="prod")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    fields = dap_enrichment_custom_fields(event)

    assert fields["flareexposurecategory"] == "Leaked Credentials"
    assert fields["flareidentityname"] == "alice@corp.example"
    assert fields["flarecredentialpassword"] == "P@ssw0rd!Example"
    assert fields["flarecredentialhashtype"] == "plaintext"
    assert fields["flarecredentialimportedat"] == "2026-11-04T23:59:00Z"
    assert fields["flarecredentialleakedat"] == "2026-10-15T00:00:00Z"
    assert fields["flarecredentialsourceid"] == "src-9001"
    assert fields["flarecredentialsourcename"] == "RedLine Stealer Combo"
    assert fields["flarecredentialsourcetype"] == "stealer_log"
    assert fields["flarecredentialemails"] == "alice@corp.example"
    assert fields["flarecredentialusernames"] == "alice"
    assert fields["flarecredentialdomains"] == "corp.example"
    assert fields["flareeventurl"] == "https://portal.corp.example/login"
    assert fields["flarecontextcategory"] == "Stealer Logs"
    assert fields["flaresourcehighlight"] == "Credential match for alice@corp.example"


def test_phase3_dap_enrichment_severity_username_and_empty_protection():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    fields = dap_enrichment_custom_fields(
        {
            "flare_issue_mode": "dap",
            "flare_event_id": "evt-phase3",
            "severity": "info",
            "usernames": ["alice"],
            "flare_actor_name": "N/A",
            "flare_event_title": "unavailable",
            "flare_tenant_notes": "null",
            "flare_listing_price": "   ",
            "flare_listing_currency": "{}",
        }
    )
    assert fields["severity"] == "Informational"
    assert fields["username"] == "alice"
    for omitted in (
        "flareactorname",
        "flareeventtitle",
        "flaretenantnotes",
        "flarelistingprice",
        "flarelistingcurrency",
    ):
        assert omitted not in fields

    invalid_sev = dap_enrichment_custom_fields({"flare_event_id": "evt-sev", "severity": "unrecognized"})
    assert "severity" not in invalid_sev


def test_phase3_resolve_dap_finding_preserves_valid_snapshot_fields_over_empty_api_values(monkeypatch):
    import FlareExposureEventCollector as m

    snapshot = {
        "flare_event_id": "evt-merge-1",
        "flare_instance_tag": "prod",
        "flare_tenant_id": "747671",
        "flare_actor_name": "known-actor",
        "flare_event_title": "Known Title",
        "severity": "high",
    }
    monkeypatch.setattr(
        m.demisto,
        "getIntegrationContext",
        lambda: {m.DAP_EVENT_SNAPSHOT_KEY: {"evt-merge-1|prod": snapshot}},
    )

    class _PartialClient:
        def get_event(self, tenant_key, uid):
            return {
                "flare_event_id": uid,
                "flare_actor_name": "N/A",
                "flare_event_title": "unavailable",
                "severity": "   ",
                "flare_listing_price": "42.0",
            }

    fields, meta = m.resolve_dap_finding_fields_from_alert_name(
        _PartialClient(),
        {"tenants": "747671"},
        alert_name="Flare - Event - prod - evt-merge-1",
        fetch_full=True,
    )
    assert meta["ok"] is True
    assert fields["flareactorname"] == "known-actor"
    assert fields["flareeventtitle"] == "Known Title"
    assert fields["severity"] == "High"
    assert fields["flarelistingprice"] == "42.0"


def _sample_payloads() -> dict[str, dict]:
    """Minimal but representative payloads for all 36 spec event types."""
    return {
        "leaked_credential": {
            "identity_name": "alice@corp.example",
            "password": "Secret123!",
            "imported_at": "2026-01-01T00:00:00Z",
            "source": {"id": "src-1", "name": "Combo List"},
        },
        "valid_credential": {
            "identity_name": "bob@corp.example",
            "credential_hash": "abc123",
            "tenant_integration_id": "idp-9",
        },
        "invalid_credential": {
            "identity_name": "carol@corp.example",
            "credential_hash": "def456",
        },
        "mitigated_credential": {
            "identity_name": "dave@corp.example",
            "mitigation_action": "password_reset",
            "credential_hash": "ghi789",
        },
        "stealer_log": {
            "malware_information": {
                "malware_family": "RedLine",
                "infected_at": "2026-01-02T00:00:00Z",
                "file_location": "C:\\Users\\alice\\AppData",
            },
            "victim_information": {
                "username": "alice",
                "hardware": ["HOSTNAME:DESKTOP-1", "CPU:Intel"],
                "ip_address": "203.0.113.10",
                "country_code": "US",
                "os": "Windows 10",
            },
            "credentials": [
                {"url": "https://portal.example", "username": "alice", "password": "p@ss", "application": "Chrome"}
            ],
            "cookies": [{"host_key": ".example.com", "name": "sid", "value": "xyz", "expires_utc": "2027-01-01"}],
        },
        "bot": {
            "name": "Bot listing",
            "price": 50,
            "currency": "USD",
            "url": "https://market.example/bot/1",
            "victim_information": {
                "installed_at": "2026-01-03T00:00:00Z",
                "country_code": "DE",
                "os": "Windows 11",
                "isp": "ExampleISP",
            },
        },
        "ransomleak": {
            "title": "Leak post",
            "url": "https://blog.example/leak",
            "content": "Plain text leak body",
            "victim_information": {
                "name": "Acme Corp",
                "domain": "acme.example",
                "industry": "Manufacturing",
                "employee_count": 500,
                "country": "US",
            },
        },
        "cc": {
            "owner": "Jane Doe",
            "bin": "411111",
            "brand": "VISA",
            "bank": "Example Bank",
            "expiration": "12/28",
            "country": "US",
            "has_cvv": True,
            "has_pin": False,
            "has_ssn": True,
            "zip": "10001",
        },
        "forum_post": {
            "content": "Forum body",
            "posted_at": "2026-01-04T00:00:00Z",
            "url": "https://forum.example/post/1",
            "actor": {"name": "poster1", "id": "a1"},
            "context": {
                "topic_title": " creds for sale ",
                "category_path_name": "Markets / Fraud",
                "category_name": "Fraud",
                "topic_id": "t-1",
            },
        },
        "forum_topic": {
            "title": "New dump",
            "first_post_preview": "preview text",
            "category_name": "Leaks",
            "tags": ["leak", "dump"],
            "posted_at": "2026-01-05T00:00:00Z",
            "last_reply_at": "2026-01-06T00:00:00Z",
            "url": "https://forum.example/topic/1",
            "actor": {"name": "op", "id": "a2"},
        },
        "forum_profile": {
            "username": "shadow",
            "title": "Vendor",
            "posts_count": 12,
            "registered_at": "2025-01-01T00:00:00Z",
            "last_active_at": "2026-01-07T00:00:00Z",
            "url": "https://forum.example/user/shadow",
        },
        "seller": {
            "about": "Trusted seller",
            "username": "vendorx",
            "rating": 4.8,
            "ratings_count": 100,
            "transactions_count": 250,
            "created_at": "2024-01-01T00:00:00Z",
            "last_active_at": "2026-01-08T00:00:00Z",
            "url": "https://market.example/seller/vendorx",
        },
        "listing": {
            "title": "Market listing title",
            "content": "Listing body",
            "price": 10,
            "currency": "usd",
            "stock_count": 3,
            "escrow": True,
            "url": "https://market.example/listing/1",
            "ship_from": ["Worldwide"],
            "actor": {"name": "seller1", "id": "s1"},
            "context": {"category_name": "Fraud"},
            "classification": {
                "classes": {"is_carding": True, "is_bypass": False},
                "types": {"is_guide": True, "is_service": False},
            },
        },
        "chat_message": {
            "content": "hello",
            "posted_at": "2026-01-09T00:00:00Z",
            "was_forwarded": True,
            "actor": {"name": "chatter", "id": "c1"},
            "context": {"conversation_name": "Private Room", "conversation_id": "conv-1"},
            "forward_info": {
                "forwarded_from_username": "origin",
                "forwarded_message_time": "2026-01-08T00:00:00Z",
                "extra_meta": "keep-me",
            },
        },
        "blog_post": {
            "description": "Blog description",
            "posted_at": "2026-01-10T00:00:00Z",
            "url": "https://blog.example/post",
            "content": "Blog content",
        },
        "paste": {
            "title": "Paste title",
            "content": "full paste content",
            "expires_at": "2026-02-01T00:00:00Z",
            "url": "https://paste.example/1",
            "syntax": "text",
            "actor": {"name": "paster", "id": "p1"},
        },
        "driller_source_code": {
            "repository": "org/repo",
            "title": "config.yml",
            "url": "https://github.com/org/repo",
            "contains_secrets": True,
            "sha": "deadbeef",
            "type": "blob",
            "created_at": "2026-01-11T00:00:00Z",
            "content": "api_key = secret",
            "actor": {"name": "dev", "id": "d1"},
            "secrets": [
                {
                    "secret_type": "api_key",
                    "secret_ciphertext": "cipher",
                    "obfuscated_content": "api_key = ****",
                    "secret_hash": "hash1",
                }
            ],
        },
        "source_code_secret": {"type": "aws_key", "position": {"start_line": 10, "end_line": 12, "start_column": 1}},
        "driller_forum_post": {
            "content": "SE answer",
            "site": "stackoverflow.com",
            "topic_title": "How to rotate keys",
            "created_at": "2026-01-12T00:00:00Z",
            "url": "https://stackoverflow.com/a/1",
            "actor": {"name": "answerer"},
            "topic_id": "q-1",
        },
        "driller_forum_topic": {
            "title": "How to rotate keys",
            "site": "stackoverflow.com",
            "tags": ["security"],
            "created_at": "2026-01-12T00:00:00Z",
            "url": "https://stackoverflow.com/q/1",
            "actor": {"name": "asker"},
        },
        "driller_google": {
            "title": "Exposed PDF",
            "url": "https://files.example/a.pdf",
            "host": "files.example",
            "filename": "a.pdf",
            "filetypes": ["pdf"],
            "search_query": "confidential filetype:pdf",
            "content": "snippet",
            "browser_url": "https://files.example/a.pdf",
        },
        "social_media_account": {
            "username": "brand_impersonator",
            "site": "twitter",
            "url": "https://twitter.com/brand_impersonator",
        },
        "lookalike": {
            "domain": "acme-login.example",
            "identifier_domains": ["acme.example"],
            "registered_at": "2026-01-13T00:00:00Z",
            "issuer": "Let's Encrypt",
            "subject": "CN=acme-login.example",
            "feed": "certificate",
            "cert_data": {"serial": "123", "not_after": "2027-01-01"},
        },
        "domain_title": {"domain": "acme-login.example", "title": "Acme Login", "unexpected_key": {"nested": True}},
        "domain_certificate": {"domain": "acme-login.example", "issuer": "LE", "san": ["www.acme-login.example"]},
        "domain_favicon": {"domain": "acme-login.example", "favicon_hash": "abc", "favicon_url": "https://x/f.ico"},
        "domain_dns_records": {"domain": "acme-login.example", "a": ["1.2.3.4"], "mx": ["mail.example"]},
        "domain_ip_address": {"domain": "acme-login.example", "ip_address": "1.2.3.4", "asn": 64500},
        "domain_screenshot": {"domain": "acme-login.example", "screenshot_url": "https://img/s.png", "taken_at": "2026-01-14"},
        "domain_whois_rdap": {"domain": "acme-login.example", "registrar": "Example", "created_at": "2025-01-01"},
        "service": {
            "ip_address": "198.51.100.8",
            "port": 443,
            "service": "https",
            "product": "nginx",
            "hostname": "vpn.example",
            "organization": "Example Org",
            "asn": 64500,
            "country_code": "US",
            "url": "https://vpn.example",
            "content": "banner text",
            "vulnerabilities": ["CVE-2024-0001"],
        },
        "bucket": {"bucket": {"host": "exposed.s3.amazonaws.com", "provider": "aws"}, "url": "https://exposed.s3.amazonaws.com"},
        "bucket_object": {
            "url": "https://exposed.s3.amazonaws.com/secret.csv",
            "bucket": {"host": "exposed.s3.amazonaws.com", "provider": "aws"},
        },
        "docker_repository": {
            "url": "https://hub.docker.com/r/org/app",
            "pull_count": 1000,
            "star_count": 12,
            "last_updated_at": "2026-01-15T00:00:00Z",
            "registered_at": "2024-01-01T00:00:00Z",
        },
        "docker_image": {
            "tags": [{"repository_name": "org/app", "name": "latest"}],
            "digest": "sha256:abc",
            "os": "linux",
            "architecture": "amd64",
            "last_pushed_at": "2026-01-16T00:00:00Z",
            "content": "image metadata",
        },
        "experimental": {
            "source": "research-feed",
            "url": "https://experimental.example/1",
            "content": "experimental content",
            "attributes": {"alpha": 1, "beta": {"nested": "value"}},
        },
    }


def test_all_36_event_types_titles_details_and_issue_description():
    from FlareExposureEventCollector import (
        SPEC_EVENT_TYPES,
        dap_enrichment_custom_fields,
        event_type_detail_rows,
        event_type_title,
        format_detail_rows,
        issue_description,
    )

    payloads = _sample_payloads()
    assert set(payloads) == set(SPEC_EVENT_TYPES)

    parent_feed = {
        "parent": {
            "data": {
                "repository": "org/repo",
                "title": "config.yml",
                "url": "https://github.com/org/repo",
                "content": "line10 secret",
                "actor": {"name": "dev"},
                "sha": "deadbeef",
                "created_at": "2026-01-11T00:00:00Z",
            }
        }
    }

    for event_type in SPEC_EVENT_TYPES:
        data = payloads[event_type]
        raw_feed = {
            "title": f"Feed title for {event_type}",
            "highlights": {"description": [f"matched text for {event_type}"]},
            "identifiers": [{"id": 1, "name": "acme.example"}],
            "tenant_metadata": {"tags": ["watch"], "notes": "note-1"},
        }
        if event_type == "source_code_secret":
            raw_feed.update(parent_feed)

        title = event_type_title(event_type, data, raw_feed)
        details = format_detail_rows(event_type_detail_rows(event_type, data, raw_feed))
        assert title, f"missing title for {event_type}"
        assert details, f"missing details for {event_type}"

        feed = {
            "metadata": {
                "uid": f"{event_type}/sample/1",
                "type": event_type,
                "severity": "high",
                "matched_at": "2026-01-20T00:00:00Z",
                "estimated_created_at": "2026-01-19T00:00:00Z",
                "flare_url": f"https://app.flare.io/#/{event_type}/1",
            },
            "identifiers": [{"id": 1, "name": "acme.example"}],
            "highlights": {"description": [f"matched text for {event_type}"]},
            "tenant_metadata": {"tags": ["watch"], "notes": "note-1"},
            "title": f"Feed title for {event_type}",
            "data": data,
        }
        if event_type == "source_code_secret":
            feed["parent"] = parent_feed["parent"]

        event = build_event("747671", feed, full_event={}, instance_tag="prod")
        event["flare_issue_mode"] = "dap"
        apply_event_type_fields(event)
        assert event["flare_event_title"] == title
        assert event["flare_event_details"]
        assert event["flare_event_status"] == "open"

        description = issue_description(event)
        assert title in description
        assert "Severity:" in description
        assert "Status:" in description
        assert "Matched date:" in description
        assert "Matched identifiers:" in description
        assert "Matched text:" in description
        assert "Created date:" in description
        assert "Tags:" in description
        assert "Notes:" in description
        assert "Flare event ID:" in description
        assert "View in Flare:" in description
        assert "=== Event details ===" in description
        assert f"event {event['flare_event_id']} (" in description

        fields = dap_enrichment_custom_fields(event)
        assert fields["flareeventtitle"] == title
        assert fields["flareeventdetails"]
        assert fields["flareeventstatus"] == "open"

        # Passwords / secrets preserved where specified.
        if event_type == "leaked_credential":
            assert "Secret123!" in description
            assert fields["flarecredentialpassword"] == "Secret123!"
        if event_type == "stealer_log":
            assert "p@ss" in description
            assert "Stolen credential" in description
        if event_type == "driller_source_code":
            assert "cipher" in description
        if event_type in {
            "domain_title",
            "domain_certificate",
            "domain_favicon",
            "domain_dns_records",
            "domain_ip_address",
            "domain_screenshot",
            "domain_whois_rdap",
        }:
            assert "acme-login.example" in description
            # Generic KV must retain unexpected / nested keys.
            if event_type == "domain_title":
                assert "Unexpected Key Nested: true" in description


def test_lookalike_update_generic_kv_preserves_nested_and_arrays():
    from FlareExposureEventCollector import event_type_detail_rows, format_detail_rows

    data = {
        "domain": "look.example",
        "records": [{"type": "A", "value": "1.2.3.4"}, {"type": "TXT", "value": "v=spf1"}],
        "meta": {"score": 0.9, "flags": ["new", "active"]},
        "brand_new_field": "visible",
    }
    details = format_detail_rows(event_type_detail_rows("domain_dns_records", data, {"title": "DNS changed"}))
    assert "Domain: look.example" in details
    assert "brand_new_field: visible" in details
    assert "records[0].type: A" in details
    assert "records[1].value: v=spf1" in details
    assert "meta.score: 0.9" in details
    assert "meta.flags: new, active" in details
