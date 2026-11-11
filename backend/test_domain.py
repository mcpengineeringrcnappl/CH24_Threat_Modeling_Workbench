"""Chapter 24 domain acceptance checks."""
import copy
import jsonschema
import pytest
from companion.config import PROFILE, domain
from companion.policy import DomainError


def record_fixture():
    return {**copy.deepcopy(PROFILE["records"][0]), "version": 1, "source": "sandbox://fixture", "observed_at": "2026-11-10"}


def test_capabilities_return_typed_defensive_threat_model_results():
    record = record_fixture()
    results = {}
    for descriptor in PROFILE["capabilities"]:
        handler, _ = domain.CAPABILITIES[descriptor["name"]]
        results[descriptor["name"]] = handler(record, descriptor["example_parameters"])
    assert results["asset_inventory"].asset == "MCP domain boundary"
    assert results["trust_boundary_modelling"].source_component == "Host"
    assert results["trust_boundary_modelling"].destination_component == "tool server"
    assert len(results["threat_catalogue"].threats) == 6
    assert all(item.defensive_mitigation for item in results["threat_catalogue"].threats)
    assert results["risk_register"].residual_score == 8
    assert results["risk_register"].proposed_patch == {"risk_review": 8}
    assert len({type(result) for result in results.values()}) == len(PROFILE["capabilities"])


def test_boundary_validation_and_approved_risk_fields():
    malformed = record_fixture()
    malformed["data"]["boundary"] = "missing-destination"
    with pytest.raises(DomainError, match="source and destination"):
        domain.trust_boundary_modelling(malformed, {})
    approved = record_fixture()
    approved["data"].update({"risk_review": 8, "review_state": "reviewed"})
    assert domain.asset_inventory(approved, {}).asset == "MCP domain boundary"


def test_capability_schemas_reject_unregistered_risk_inputs():
    for descriptor in PROFILE["capabilities"]:
        jsonschema.validate(descriptor["example_parameters"], descriptor["parameter_schema"])
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"execute_security_test": True}, descriptor["parameter_schema"])


def test_all_domain_entities_and_capabilities_are_declared():
    assert PROFILE["chapter"] == 24
    assert len(PROFILE["entities"]) >= 4
    assert len(PROFILE["capabilities"]) == 4
    jsonschema.validate(PROFILE["records"][0]["data"], PROFILE["record_schema"])
