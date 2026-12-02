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
    assert "Available packs: global, in, nz" in str(excinfo.value)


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

    for country in ("global", "in", "nz"):
        pack = load_country_pack(country, base_dir=repo_root)
        for rule in pack.rules:
            assert rule.source_url in lock_data, f"URL {rule.source_url} missing from sources.lock.json"
            entry = lock_data[rule.source_url]
            assert entry["jurisdiction"] == country
            assert rule.id in entry["rule_ids"]
            assert entry["checked_on"] == rule.checked_on
