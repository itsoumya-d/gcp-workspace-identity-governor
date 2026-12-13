import json
import pathlib
import pytest
from src.governor import (
    load_country_pack,
    JurisdictionGovernor,
    CountryPack,
    CountryRule,
)


def test_default_country_loads_global():
    pack = load_country_pack()
    assert pack.country == "global"
    assert len(pack.rules) >= 3
    assert pack.get_rule("GLOBAL-IAM-01") is not None
    assert pack.get_rule("GLOBAL-IAM-01").source_url == "https://csrc.nist.gov/publications/detail/sp/800-207/final"


def test_unknown_country_raises_clear_error():
    with pytest.raises(ValueError) as excinfo:
        load_country_pack("xyz_invalid")
    assert "Unsupported country pack 'xyz_invalid'" in str(excinfo.value)
    assert "Available packs:" in str(excinfo.value)
    for code in ("gb", "global", "in", "nl", "nz", "sg"):
        assert code in str(excinfo.value)


def test_invalid_country_input():
    with pytest.raises(ValueError) as excinfo:
        load_country_pack("")
    assert "Country code must be a non-empty string" in str(excinfo.value)


def test_india_pack_loads_statutory_rules():
    pack = load_country_pack("in")
    assert pack.country == "in"
    assert len(pack.rules) == 3

    rule_ids = {r.id for r in pack.rules}
    assert "IN-CERTIN-2022-LOGS" in rule_ids
    assert "IN-DPDPA-2023-DATA-PROTECTION" in rule_ids
    assert "IN-RBI-2023-PRIVILEGED-ACCESS" in rule_ids


def test_india_certin_log_retention_rule():
    # Official Source: https://www.cert-in.org.in/Directions2022.jsp
    gov = JurisdictionGovernor(country="in")
    assert gov.pack.get_rule("IN-CERTIN-2022-LOGS").source_url == "https://www.cert-in.org.in/Directions2022.jsp"

    # Compliant: 180 days retention meets CERT-In Directions 2022
    comp = gov.audit_logging_policy(retention_days=180)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["required_min_days"] == 180
    assert comp["source_url"] == "https://www.cert-in.org.in/Directions2022.jsp"

    # Non-compliant: 90 days retention violates CERT-In Directions 2022
    viol = gov.audit_logging_policy(retention_days=90)
    assert viol["compliant"] is False
    assert viol["action"] == "ENFORCE_RETENTION_EXPANSION"


def test_india_dpdpa_data_protection_rule():
    # Official Source: https://www.meity.gov.in/content/digital-personal-data-protection-act-2023
    gov = JurisdictionGovernor(country="in")
    assert gov.pack.get_rule("IN-DPDPA-2023-DATA-PROTECTION").source_url == (
        "https://www.meity.gov.in/content/digital-personal-data-protection-act-2023"
    )

    # Compliant: CMEK encryption enabled and unrestricted indexing blocked
    comp = gov.audit_data_protection_policy(has_cmek=True, allows_unrestricted_indexing=False)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"

    # Non-compliant: CMEK missing for sensitive personal data
    viol = gov.audit_data_protection_policy(has_cmek=False, allows_unrestricted_indexing=False)
    assert viol["compliant"] is False
    assert viol["cmek_compliant"] is False
    assert viol["action"] == "RESTRICT_UNPROTECTED_DATA_ACCESS"


def test_india_rbi_privileged_access_rule():
    # Official Source: https://m.rbi.org.in/Scripts/BS_ViewMasCirculardetails.aspx?id=12111
    gov = JurisdictionGovernor(country="in")
    assert gov.pack.get_rule("IN-RBI-2023-PRIVILEGED-ACCESS").source_url == (
        "https://m.rbi.org.in/Scripts/BS_ViewMasCirculardetails.aspx?id=12111"
    )

    # Compliant: No persistent admin sessions and quarterly access review (90 days)
    comp = gov.audit_privileged_access_policy(is_persistent_admin=False, review_cycle_days=90)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"

    # Non-compliant: Persistent administrative console access or stale access review
    viol = gov.audit_privileged_access_policy(is_persistent_admin=True, review_cycle_days=180)
    assert viol["compliant"] is False
    assert viol["admin_session_compliant"] is False
    assert viol["review_cycle_compliant"] is False
    assert viol["action"] == "REVOKE_PERSISTENT_ADMIN"


def test_nz_pack_loads_official_rules():
    pack = load_country_pack("nz")
    assert pack.country == "nz"
    assert len(pack.rules) == 4

    rule_ids = {r.id for r in pack.rules}
    assert "NZ-PRIVACY-2020-BREACH-72H" in rule_ids
    assert "NZ-PRIVACY-2020-IPP5-SECURITY" in rule_ids
    assert "NZ-NCSC-LEAST-PRIVILEGE" in rule_ids
    assert "NZ-PRIVACY-2020-IPP12-OVERSEAS" in rule_ids


def test_nz_breach_reporting_and_logging_rule():
    # Official Source: https://www.privacy.org.nz/resources-and-learning/knowledge-base/view/536/
    src = "https://www.privacy.org.nz/resources-and-learning/knowledge-base/view/536/"
    gov = JurisdictionGovernor(country="nz")
    assert gov.pack.get_rule("NZ-PRIVACY-2020-BREACH-72H").source_url == src

    # Compliant: reported within OPC 72-hour window with active retention policy
    comp = gov.audit_logging_policy(retention_days=90, reporting_hours=72)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["max_reporting_window_hours"] == 72
    assert comp["source_url"] == src

    # Non-compliant: breach reporting delayed past 72 hours
    viol = gov.audit_logging_policy(retention_days=90, reporting_hours=96)
    assert viol["compliant"] is False
    assert viol["action"] == "ESCALATE_BREACH_NOTIFICATION"


def test_nz_privacy_ipp5_security_rule():
    # Official Source: https://www.privacy.org.nz/privacy-principles/5/
    src = "https://www.privacy.org.nz/privacy-principles/5/"
    gov = JurisdictionGovernor(country="nz")
    assert gov.pack.get_rule("NZ-PRIVACY-2020-IPP5-SECURITY").source_url == src

    # Compliant: reasonable safeguards in place and unrestricted indexing blocked (CMEK not mandatory in IPP 5)
    comp = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=False, has_reasonable_safeguards=True
    )
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    # Non-compliant: unrestricted indexing exposes personal information to unauthorised access
    viol = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=True, has_reasonable_safeguards=True
    )
    assert viol["compliant"] is False
    assert viol["indexing_compliant"] is False
    assert viol["action"] == "RESTRICT_UNPROTECTED_DATA_ACCESS"


def test_nz_ncsc_least_privilege_rule():
    # Official Source: https://www.ncsc.govt.nz/protect-your-organisation/principle-of-least-privilege/
    src = "https://www.ncsc.govt.nz/protect-your-organisation/principle-of-least-privilege/"
    gov = JurisdictionGovernor(country="nz")
    assert gov.pack.get_rule("NZ-NCSC-LEAST-PRIVILEGE").source_url == src

    # Compliant: dedicated admin account separated from everyday user account + periodic review
    comp = gov.audit_privileged_access_policy(is_persistent_admin=False, review_cycle_days=90)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    # Non-compliant: persistent administrative access without separation / JIT bounds
    viol = gov.audit_privileged_access_policy(is_persistent_admin=True, review_cycle_days=90)
    assert viol["compliant"] is False
    assert viol["admin_session_compliant"] is False
    assert viol["action"] == "REVOKE_PERSISTENT_ADMIN"


def test_nz_privacy_ipp12_cross_border_rule():
    # Official Source: https://www.privacy.org.nz/privacy-principles/12/
    src = "https://www.privacy.org.nz/privacy-principles/12/"
    gov = JurisdictionGovernor(country="nz")
    assert gov.pack.get_rule("NZ-PRIVACY-2020-IPP12-OVERSEAS").source_url == src

    # Compliant: receiving entity bound by comparable safeguards
    comp = gov.audit_cross_border_disclosure(has_comparable_safeguards=True)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    # Non-compliant: no NZ Privacy Act coverage, safeguards, clauses, or express authorisation
    viol = gov.audit_cross_border_disclosure()
    assert viol["compliant"] is False
    assert viol["action"] == "BLOCK_OVERSEAS_DISCLOSURE"


def test_sources_lock_matches_pack_rules():
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    lock_file = repo_root / "sources.lock.json"
    assert lock_file.is_file()

    with lock_file.open("r", encoding="utf-8") as f:
        lock_data = json.load(f)

    for country in ("global", "in", "nl", "nz", "sg"):
        pack = load_country_pack(country, base_dir=repo_root)
        for rule in pack.rules:
            assert rule.source_url in lock_data, f"URL {rule.source_url} missing from sources.lock.json"
            entry = lock_data[rule.source_url]
            assert entry["jurisdiction"] == country
            assert rule.id in entry["rule_ids"]
            assert entry["checked_on"] == rule.checked_on


def test_sg_pack_loads_official_rules():
    pack = load_country_pack("sg")
    assert pack.country == "sg"
    assert len(pack.rules) == 3

    rule_ids = {r.id for r in pack.rules}
    assert "SG-PDPA-2012-BREACH-3DAYS" in rule_ids
    assert "SG-PDPA-2012-PROTECTION" in rule_ids
    assert "SG-PDPA-2012-TRANSFER-LIMITATION" in rule_ids


def test_sg_pdpc_breach_3_day_notification_rule():
    # Official Source: https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach
    # Official example: uploaded customer credit-card list triggers mandatory PDPC notification within 3 calendar days (72h).
    src = "https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach"
    gov = JurisdictionGovernor(country="sg")
    rule = gov.pack.get_rule("SG-PDPA-2012-BREACH-3DAYS")
    assert rule is not None
    assert rule.source_url == src
    assert rule.values["significant_scale_threshold_individuals"] == 500

    comp = gov.audit_logging_policy(retention_days=90, reporting_hours=72)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["max_reporting_window_hours"] == 72
    assert comp["source_url"] == src

    viol = gov.audit_logging_policy(retention_days=90, reporting_hours=96)
    assert viol["compliant"] is False
    assert viol["action"] == "ESCALATE_BREACH_NOTIFICATION"


def test_sg_pdpc_protection_obligation_rule():
    # Official Source: https://www.pdpc.gov.sg/data-protection-obligations
    src = "https://www.pdpc.gov.sg/data-protection-obligations"
    gov = JurisdictionGovernor(country="sg")
    assert gov.pack.get_rule("SG-PDPA-2012-PROTECTION").source_url == src

    comp = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=False, has_reasonable_safeguards=True
    )
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    viol = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=True, has_reasonable_safeguards=True
    )
    assert viol["compliant"] is False
    assert viol["indexing_compliant"] is False
    assert viol["action"] == "RESTRICT_UNPROTECTED_DATA_ACCESS"


def test_sg_pdpc_transfer_limitation_rule():
    # Official Source: https://www.pdpc.gov.sg/organisations/resources/guidance-by-topic/guide-to-cross-border-data-transfers
    src = "https://www.pdpc.gov.sg/organisations/resources/guidance-by-topic/guide-to-cross-border-data-transfers"
    gov = JurisdictionGovernor(country="sg")
    assert gov.pack.get_rule("SG-PDPA-2012-TRANSFER-LIMITATION").source_url == src

    # Contracts specifying PDPA-comparable protections meet the Transfer Limitation Obligation
    comp = gov.audit_cross_border_disclosure(has_enforceable_clauses=True)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    # Bare overseas transfer or NZ-only nexus must be blocked for SG
    viol = gov.audit_cross_border_disclosure(target_subject_to_nz_act=True)
    assert viol["compliant"] is False
    assert viol["action"] == "BLOCK_OVERSEAS_DISCLOSURE"


def test_sg_fixed_eval_suite_refusals_and_grants():
    # Refusals tested first (6/6), followed by grants tested (6/6), from packs/sg/eval_cases.json
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    cases = json.loads((repo_root / "packs" / "sg" / "eval_cases.json").read_text(encoding="utf-8"))
    assert len(cases) == 12
    assert all(c["expected_compliant"] is False for c in cases[:6])
    assert all(c["expected_compliant"] is True for c in cases[6:])

    gov = JurisdictionGovernor(country="sg")
    method_map = {
        "logging": gov.audit_logging_policy,
        "data_protection": gov.audit_data_protection_policy,
        "cross_border_disclosure": gov.audit_cross_border_disclosure,
    }
    for case in cases:
        res = method_map[case["policy_check"]](**case["inputs"])
        assert res["compliant"] is case["expected_compliant"], case["case_id"]
        assert res["action"] == case["expected_action"], case["case_id"]


def test_nl_pack_loads_official_rules():
    pack = load_country_pack("nl")
    assert pack.country == "nl"
    assert len(pack.rules) == 3

    rule_ids = {r.id for r in pack.rules}
    assert "NL-AP-GDPR-BREACH-72H" in rule_ids
    assert "NL-AP-GDPR-ART32-SECURITY" in rule_ids
    assert "NL-AP-GDPR-EEA-TRANSFER" in rule_ids


def test_nl_ap_breach_72_hour_notification_rule():
    # Official Source: https://www.autoriteitpersoonsgegevens.nl/en/themes/security/data-breaches/this-is-how-you-report-a-data-breach
    src = "https://www.autoriteitpersoonsgegevens.nl/en/themes/security/data-breaches/this-is-how-you-report-a-data-breach"
    gov = JurisdictionGovernor(country="nl")
    rule = gov.pack.get_rule("NL-AP-GDPR-BREACH-72H")
    assert rule is not None
    assert rule.source_url == src
    assert rule.values["incident_reporting_window_hours"] == 72

    comp = gov.audit_logging_policy(retention_days=90, reporting_hours=72)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["max_reporting_window_hours"] == 72
    assert comp["source_url"] == src

    viol = gov.audit_logging_policy(retention_days=90, reporting_hours=96)
    assert viol["compliant"] is False
    assert viol["action"] == "ESCALATE_BREACH_NOTIFICATION"


def test_nl_ap_art32_security_measures_rule():
    # Official Source: https://www.autoriteitpersoonsgegevens.nl/en/themes/security/security-of-personal-data/security-measures
    src = "https://www.autoriteitpersoonsgegevens.nl/en/themes/security/security-of-personal-data/security-measures"
    gov = JurisdictionGovernor(country="nl")
    assert gov.pack.get_rule("NL-AP-GDPR-ART32-SECURITY").source_url == src

    comp = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=False, has_reasonable_safeguards=True
    )
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    viol = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=True, has_reasonable_safeguards=True
    )
    assert viol["compliant"] is False
    assert viol["indexing_compliant"] is False
    assert viol["action"] == "RESTRICT_UNPROTECTED_DATA_ACCESS"


def test_nl_ap_eea_transfer_rule():
    # Official Source: https://www.autoriteitpersoonsgegevens.nl/en/themes/international/transfer-within-and-outside-the-eea
    src = "https://www.autoriteitpersoonsgegevens.nl/en/themes/international/transfer-within-and-outside-the-eea"
    gov = JurisdictionGovernor(country="nl")
    assert gov.pack.get_rule("NL-AP-GDPR-EEA-TRANSFER").source_url == src

    comp = gov.audit_cross_border_disclosure(has_enforceable_clauses=True)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src

    viol = gov.audit_cross_border_disclosure(target_subject_to_nz_act=True)
    assert viol["compliant"] is False
    assert viol["action"] == "BLOCK_OVERSEAS_DISCLOSURE"


def test_nl_fixed_eval_suite_refusals_and_grants():
    # Refusals tested first (6/6), followed by grants tested (6/6), from packs/nl/eval_cases.json
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    cases = json.loads((repo_root / "packs" / "nl" / "eval_cases.json").read_text(encoding="utf-8"))
    assert len(cases) == 12
    assert all(c["expected_compliant"] is False for c in cases[:6])
    assert all(c["expected_compliant"] is True for c in cases[6:])

    gov = JurisdictionGovernor(country="nl")
    method_map = {
        "logging": gov.audit_logging_policy,
        "data_protection": gov.audit_data_protection_policy,
        "cross_border_disclosure": gov.audit_cross_border_disclosure,
    }
    for case in cases:
        res = method_map[case["policy_check"]](**case["inputs"])
        assert res["compliant"] is case["expected_compliant"], case["case_id"]
        assert res["action"] == case["expected_action"], case["case_id"]


def test_gb_pack_loads_official_rules():
    pack = load_country_pack("gb")
    assert pack.country == "gb"
    assert len(pack.rules) == 3

    rule_ids = {r.id for r in pack.rules}
    assert "GB-ICO-UKGDPR-BREACH-72H" in rule_ids
    assert "GB-ICO-UKGDPR-SECURITY" in rule_ids
    assert "GB-ICO-UKGDPR-RESTRICTED-TRANSFER" in rule_ids


def test_gb_ico_breach_72_hour_notification_rule():
    # Official Source: https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/
    src = "https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/"
    gov = JurisdictionGovernor(country="gb")
    rule = gov.pack.get_rule("GB-ICO-UKGDPR-BREACH-72H")
    assert rule is not None
    assert rule.source_url == src
    assert rule.values["incident_reporting_window_hours"] == 72

    viol = gov.audit_logging_policy(retention_days=90, reporting_hours=96)
    assert viol["compliant"] is False
    assert viol["action"] == "ESCALATE_BREACH_NOTIFICATION"

    comp = gov.audit_logging_policy(retention_days=90, reporting_hours=72)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["max_reporting_window_hours"] == 72
    assert comp["source_url"] == src


def test_gb_ico_security_principle_rule():
    # Official Source: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/security/a-guide-to-data-security/
    src = "https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/security/a-guide-to-data-security/"
    gov = JurisdictionGovernor(country="gb")
    assert gov.pack.get_rule("GB-ICO-UKGDPR-SECURITY").source_url == src

    viol = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=True, has_reasonable_safeguards=True
    )
    assert viol["compliant"] is False
    assert viol["indexing_compliant"] is False
    assert viol["action"] == "RESTRICT_UNPROTECTED_DATA_ACCESS"

    comp = gov.audit_data_protection_policy(
        has_cmek=False, allows_unrestricted_indexing=False, has_reasonable_safeguards=True
    )
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src


def test_gb_ico_restricted_transfer_rule():
    # Official Source: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/
    src = "https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/"
    gov = JurisdictionGovernor(country="gb")
    assert gov.pack.get_rule("GB-ICO-UKGDPR-RESTRICTED-TRANSFER").source_url == src

    viol = gov.audit_cross_border_disclosure(target_subject_to_nz_act=True)
    assert viol["compliant"] is False
    assert viol["action"] == "BLOCK_OVERSEAS_DISCLOSURE"

    comp = gov.audit_cross_border_disclosure(has_enforceable_clauses=True)
    assert comp["compliant"] is True
    assert comp["action"] == "APPROVED"
    assert comp["source_url"] == src


def test_gb_fixed_eval_suite_refusals_and_grants():
    # Refusals tested first (6/6), followed by grants tested (6/6), from packs/gb/eval_cases.json
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    cases = json.loads((repo_root / "packs" / "gb" / "eval_cases.json").read_text(encoding="utf-8"))
    assert len(cases) == 12
    assert all(c["expected_compliant"] is False for c in cases[:6])
    assert all(c["expected_compliant"] is True for c in cases[6:])

    gov = JurisdictionGovernor(country="gb")
    method_map = {
        "logging": gov.audit_logging_policy,
        "data_protection": gov.audit_data_protection_policy,
        "cross_border_disclosure": gov.audit_cross_border_disclosure,
    }
    for case in cases:
        res = method_map[case["policy_check"]](**case["inputs"])
        assert res["compliant"] is case["expected_compliant"], case["case_id"]
        assert res["action"] == case["expected_action"], case["case_id"]
