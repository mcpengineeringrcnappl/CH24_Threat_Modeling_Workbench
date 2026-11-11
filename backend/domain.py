"""Typed defensive threat-model capabilities over synthetic architecture fixtures."""

from pydantic import BaseModel, ConfigDict, ValidationError

from companion.policy import DomainError


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssetData(Contract):
    asset: str
    boundary: str
    mitigation_credit: int
    risk_review: int | None = None
    review_state: str | None = None
    risk_review: int | None = None
    review_state: str | None = None


class CapabilityResult(Contract):
    source: str
    observed_at: str
    limitation: str = "Synthetic threat-modeling fixture; not a penetration test, security certification, or production assessment."


class AssetInventoryResult(CapabilityResult):
    allowed: bool = True
    summary: str
    asset: str
    classification: str
    owner: str


class TrustBoundaryResult(CapabilityResult):
    allowed: bool = True
    summary: str
    asset: str
    source_component: str
    destination_component: str
    trust_transition: str


class Threat(Contract):
    category: str
    owner: str
    defensive_mitigation: str


class ThreatCatalogueResult(CapabilityResult):
    allowed: bool = True
    summary: str
    asset: str
    threats: list[Threat]
    abuse_case: str


class RiskRegisterResult(CapabilityResult):
    allowed: bool = True
    summary: str
    asset: str
    likelihood: int
    impact: int
    mitigation_credit: int
    residual_score: int
    proposed_patch: dict


STRIDE_THREATS = (
    ("Spoofing", "Validate issuer, audience, and principal binding."),
    ("Tampering", "Validate schemas and verify evidence digests."),
    ("Repudiation", "Record correlated actor and decision audit events."),
    ("Information disclosure", "Enforce tenant- and record-scoped retrieval."),
    ("Denial of service", "Bound input size, duration, and request quotas."),
    ("Elevation of privilege", "Require least privilege and independent approval."),
)


def validated_data(record):
    try:
        return AssetData.model_validate(record["data"])
    except (KeyError, ValidationError) as error:
        raise DomainError("invalid_threat_context", "Threat-model context failed its typed contract.", 502) from error


def asset_inventory(record, parameters):
    data = validated_data(record)
    return AssetInventoryResult(summary="Retrieved the synthetic asset and its assigned review owner.",
                                asset=data.asset, classification="architecture-boundary",
                                owner="security-review", source=record["source"], observed_at=record["observed_at"])


def trust_boundary_modelling(record, parameters):
    data = validated_data(record)
    parts = [part.strip() for part in data.boundary.split("->", maxsplit=1)]
    if len(parts) != 2 or not all(parts):
        raise DomainError("invalid_trust_boundary", "Trust boundary must name source and destination components.", 502)
    return TrustBoundaryResult(summary="Modeled a source-labeled trust transition; it does not assert a security guarantee.",
                               asset=data.asset, source_component=parts[0], destination_component=parts[1],
                               trust_transition="explicit-boundary-review-required",
                               source=record["source"], observed_at=record["observed_at"])


def threat_catalogue(record, parameters):
    data = validated_data(record)
    threats = [Threat(category=category, owner="security-review", defensive_mitigation=mitigation)
               for category, mitigation in STRIDE_THREATS]
    return ThreatCatalogueResult(summary=f"Returned {len(threats)} defensive STRIDE review prompts.",
                                 asset=data.asset, threats=threats,
                                 abuse_case="Untrusted retrieved text attempts to select a privileged tool." if parameters.get("include_abuse_case", True) else "Not included.",
                                 source=record["source"], observed_at=record["observed_at"])


def risk_register(record, parameters):
    data = validated_data(record)
    likelihood = parameters.get("likelihood", 3)
    impact = parameters.get("impact", 4)
    residual = max(1, likelihood * impact - data.mitigation_credit)
    return RiskRegisterResult(summary="Calculated a synthetic risk-priority score for human review; this is not a security rating.",
                              asset=data.asset, likelihood=likelihood, impact=impact,
                              mitigation_credit=data.mitigation_credit, residual_score=residual,
                              proposed_patch={"risk_review": residual},
                              source=record["source"], observed_at=record["observed_at"])


CAPABILITIES = {
    "asset_inventory": (asset_inventory, AssetInventoryResult),
    "trust_boundary_modelling": (trust_boundary_modelling, TrustBoundaryResult),
    "threat_catalogue": (threat_catalogue, ThreatCatalogueResult),
    "risk_register": (risk_register, RiskRegisterResult),
}


def evaluate_capability(record, capability, parameters):
    if capability not in CAPABILITIES:
        raise DomainError("unknown_threat_capability", "Unknown defensive threat-model capability.", 404)
    handler, _ = CAPABILITIES[capability]
    output = handler(record, parameters)
    return {"allowed": output.allowed, "summary": output.summary,
            "facts": output.model_dump(mode="json"),
            "proposed_patch": getattr(output, "proposed_patch", {})}


def evaluate(record, parameters):
    return evaluate_capability(record, "risk_register", parameters)
