import json
import pathlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CountryRule:
    id: str
    domain: str
    what_it_decides: str
    values: Dict[str, Any]
    source_url: str
    checked_on: str


@dataclass
class CountryPack:
    country: str
    rules: List[CountryRule]
    rules_by_id: Dict[str, CountryRule] = field(init=False)

    def __post_init__(self):
        self.rules_by_id = {r.id: r for r in self.rules}

    def get_rule(self, rule_id: str) -> Optional[CountryRule]:
        return self.rules_by_id.get(rule_id)

    def get_rule_by_domain(self, domain: str) -> Optional[CountryRule]:
        """Returns the first rule matching the given regulatory domain, if present."""
        for rule in self.rules:
            if rule.domain == domain:
                return rule
        return None


def load_country_pack(
    country: str = "global", base_dir: Optional[pathlib.Path] = None
) -> CountryPack:
    """Loads and validates a country pack from packs/<country>/rules.json.

    The country parameter defaults to 'global'. If an unknown country is specified,
    raises a descriptive ValueError without guessing.
    """
    if not country or not isinstance(country, str):
        raise ValueError("Country code must be a non-empty string.")

    country_normalized = country.strip().lower()

    if base_dir is None:
        # Search from repository root
        base_dir = pathlib.Path(__file__).resolve().parent.parent.parent

    pack_dir = base_dir / "packs" / country_normalized
    rules_file = pack_dir / "rules.json"

    if not rules_file.is_file():
        available = []
        packs_root = base_dir / "packs"
        if packs_root.is_dir():
            available = sorted(
                [p.name for p in packs_root.iterdir() if p.is_dir() and (p / "rules.json").is_file()]
            )
        avail_str = ", ".join(available) if available else "none"
        raise ValueError(
            f"Unsupported country pack '{country}'. Available packs: {avail_str}."
        )

    with rules_file.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"Pack rules in {rules_file} must be a JSON array.")

    rules = []
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Rule at index {idx} in {rules_file} must be an object.")
        for req_key in ("id", "domain", "what_it_decides", "values", "source_url", "checked_on"):
            if req_key not in item:
                raise ValueError(f"Rule {item.get('id', idx)} is missing required key '{req_key}'.")
        rules.append(
            CountryRule(
                id=str(item["id"]),
                domain=str(item["domain"]),
                what_it_decides=str(item["what_it_decides"]),
                values=dict(item["values"]),
                source_url=str(item["source_url"]),
                checked_on=str(item["checked_on"]),
            )
        )

    return CountryPack(country=country_normalized, rules=rules)


class JurisdictionGovernor:
    """Evaluates cloud identity and operational security against country-specific regulatory packs."""

    def __init__(self, country: str = "global", pack: Optional[CountryPack] = None):
        self.country = country.strip().lower()
        self.pack = pack or load_country_pack(self.country)

    def audit_logging_policy(
        self, retention_days: int, reporting_hours: Optional[int] = None
    ) -> Dict[str, Any]:
        """Audits log retention and breach reporting windows against the jurisdiction's rules."""
        rule = self.pack.get_rule_by_domain("logging")
        if rule:
            min_days = rule.values.get("min_log_retention_days")
            max_report_hours = rule.values.get("incident_reporting_window_hours")
            retention_ok = retention_days >= min_days if min_days is not None else retention_days > 0
            reporting_ok = (
                reporting_hours <= max_report_hours
                if (reporting_hours is not None and max_report_hours is not None)
                else True
            )
            compliant = retention_ok and reporting_ok
            if not retention_ok:
                action = "ENFORCE_RETENTION_EXPANSION"
            elif not reporting_ok:
                action = "ESCALATE_BREACH_NOTIFICATION"
            else:
                action = "APPROVED"
            return {
                "jurisdiction": self.country,
                "rule_id": rule.id,
                "compliant": compliant,
                "required_min_days": min_days,
                "max_reporting_window_hours": max_report_hours,
                "configured_days": retention_days,
                "configured_reporting_hours": reporting_hours,
                "source_url": rule.source_url,
                "action": action,
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "configured_days": retention_days,
            "action": "APPROVED",
        }

    def audit_data_protection_policy(
        self,
        has_cmek: bool,
        allows_unrestricted_indexing: bool,
        has_reasonable_safeguards: bool = True,
    ) -> Dict[str, Any]:
        """Audits encryption, access safeguards, and data indexing policies against pack rules."""
        rule = self.pack.get_rule_by_domain("data_protection")
        if rule:
            requires_cmek = rule.values.get("require_cmek_encryption", False)
            prohibits_unrestricted = rule.values.get("prohibit_unrestricted_data_indexing", True)
            requires_safeguards = rule.values.get("require_reasonable_safeguards", False)

            cmek_ok = (not requires_cmek) or has_cmek
            indexing_ok = (not prohibits_unrestricted) or (not allows_unrestricted_indexing)
            safeguards_ok = (not requires_safeguards) or has_reasonable_safeguards
            compliant = cmek_ok and indexing_ok and safeguards_ok

            return {
                "jurisdiction": self.country,
                "rule_id": rule.id,
                "compliant": compliant,
                "cmek_compliant": cmek_ok,
                "indexing_compliant": indexing_ok,
                "safeguards_compliant": safeguards_ok,
                "source_url": rule.source_url,
                "action": "APPROVED" if compliant else "RESTRICT_UNPROTECTED_DATA_ACCESS",
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "action": "APPROVED",
        }

    def audit_privileged_access_policy(
        self, is_persistent_admin: bool, review_cycle_days: int
    ) -> Dict[str, Any]:
        """Audits administrative session and review cadences against regulatory requirements."""
        rule = self.pack.get_rule_by_domain("privileged_access")
        if rule:
            disallow_persistent = rule.values.get("disallow_persistent_admin", True)
            max_review = rule.values.get("max_privileged_review_cycle_days")

            admin_ok = (not disallow_persistent) or (not is_persistent_admin)
            review_ok = (
                review_cycle_days <= max_review
                if max_review is not None
                else review_cycle_days > 0
            )
            compliant = admin_ok and review_ok

            return {
                "jurisdiction": self.country,
                "rule_id": rule.id,
                "compliant": compliant,
                "admin_session_compliant": admin_ok,
                "review_cycle_compliant": review_ok,
                "source_url": rule.source_url,
                "action": "APPROVED" if compliant else "REVOKE_PERSISTENT_ADMIN",
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "action": "APPROVED",
        }

    def audit_cross_border_disclosure(
        self,
        target_subject_to_nz_act: bool = False,
        has_comparable_safeguards: bool = False,
        has_enforceable_clauses: bool = False,
        has_express_authorisation: bool = False,
    ) -> Dict[str, Any]:
        """Audits cross-border personal data disclosure gateways (e.g. NZ Privacy Act IPP 12)."""
        rule = self.pack.get_rule_by_domain("cross_border_disclosure")
        if rule:
            requires_gate = rule.values.get("require_comparable_safeguards_or_consent", True)
            allow_nz_business = rule.values.get("allow_nz_carrying_on_business", True)
            gateway_ok = (
                (allow_nz_business and target_subject_to_nz_act)
                or has_comparable_safeguards
                or has_enforceable_clauses
                or has_express_authorisation
            )
            compliant = (not requires_gate) or gateway_ok
            return {
                "jurisdiction": self.country,
                "rule_id": rule.id,
                "compliant": compliant,
                "source_url": rule.source_url,
                "action": "APPROVED" if compliant else "BLOCK_OVERSEAS_DISCLOSURE",
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "action": "APPROVED",
        }
