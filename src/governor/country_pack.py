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

    def audit_logging_policy(self, retention_days: int) -> Dict[str, Any]:
        """Audits audit log retention against the jurisdiction's regulatory floor."""
        cert_rule = self.pack.get_rule("IN-CERTIN-2022-LOGS")
        if cert_rule:
            min_days = cert_rule.values.get("min_log_retention_days", 180)
            compliant = retention_days >= min_days
            return {
                "jurisdiction": self.country,
                "rule_id": cert_rule.id,
                "compliant": compliant,
                "required_min_days": min_days,
                "configured_days": retention_days,
                "source_url": cert_rule.source_url,
                "action": "APPROVED" if compliant else "ENFORCE_RETENTION_EXPANSION",
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "configured_days": retention_days,
            "action": "APPROVED",
        }

    def audit_data_protection_policy(
        self, has_cmek: bool, allows_unrestricted_indexing: bool
    ) -> Dict[str, Any]:
        """Audits encryption and data indexing policies against statutory data protection requirements."""
        dpdpa_rule = self.pack.get_rule("IN-DPDPA-2023-DATA-PROTECTION")
        if dpdpa_rule:
            requires_cmek = dpdpa_rule.values.get("require_cmek_encryption", True)
            prohibits_unrestricted = dpdpa_rule.values.get("prohibit_unrestricted_data_indexing", True)

            cmek_ok = (not requires_cmek) or has_cmek
            indexing_ok = (not prohibits_unrestricted) or (not allows_unrestricted_indexing)
            compliant = cmek_ok and indexing_ok

            return {
                "jurisdiction": self.country,
                "rule_id": dpdpa_rule.id,
                "compliant": compliant,
                "cmek_compliant": cmek_ok,
                "indexing_compliant": indexing_ok,
                "source_url": dpdpa_rule.source_url,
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
        rbi_rule = self.pack.get_rule("IN-RBI-2023-PRIVILEGED-ACCESS")
        if rbi_rule:
            disallow_persistent = rbi_rule.values.get("disallow_persistent_admin", True)
            max_review = rbi_rule.values.get("max_privileged_review_cycle_days", 90)

            admin_ok = (not disallow_persistent) or (not is_persistent_admin)
            review_ok = review_cycle_days <= max_review
            compliant = admin_ok and review_ok

            return {
                "jurisdiction": self.country,
                "rule_id": rbi_rule.id,
                "compliant": compliant,
                "admin_session_compliant": admin_ok,
                "review_cycle_compliant": review_ok,
                "source_url": rbi_rule.source_url,
                "action": "APPROVED" if compliant else "REVOKE_PERSISTENT_ADMIN",
            }
        return {
            "jurisdiction": self.country,
            "rule_id": "GLOBAL-DEFAULT",
            "compliant": True,
            "action": "APPROVED",
        }
