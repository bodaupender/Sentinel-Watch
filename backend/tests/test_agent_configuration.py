"""Per-agent configuration versioning and validation tests."""

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from sentinelwatch_backend.api.v1.agent_communication import (
    _effective_agent_config,
    _sign_config_for_agent,
)
from sentinelwatch_backend.api.v1.agents import AgentConfigUpdate, get_agent_config
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.security.config_signing import verify_signature


def test_agent_configuration_uses_endpoint_override_and_version():
    set_config(BackendConfig(agent_config={"version": 4}))
    assigned = {"collection_intervals": {"process": 10}}
    agent = SimpleNamespace(assigned_config=assigned, config_version=7)

    config, version = _effective_agent_config(agent)

    assert config is assigned
    assert version == 7


def test_agent_without_override_receives_current_server_default_version():
    set_config(BackendConfig(agent_config={"version": 4}))
    agent = SimpleNamespace(assigned_config=None, config_version=2)

    config, version = _effective_agent_config(agent)

    assert config["collection_intervals"]["process"] == 30
    assert version == 4


def test_agent_interval_updates_enforce_safe_bounds():
    settings = AgentConfigUpdate(collection_intervals={"process": 3, "service": 15})

    assert settings.collection_intervals == {"process": 3, "service": 15}
    with pytest.raises(ValidationError):
        AgentConfigUpdate(collection_intervals={"process": 1})
    with pytest.raises(ValidationError):
        AgentConfigUpdate(collection_intervals={"unknown": 30})


def test_config_signature_is_a_real_hmac_bound_to_version_and_payload():
    secret = "unit-test-config-signing-secret-0123456789"
    set_config(BackendConfig(auth={"jwt_secret": secret}, agent_config={"version": 4}))
    agent = SimpleNamespace(assigned_config=None, config_version=2)

    config, version = _effective_agent_config(agent)
    signature = _sign_config_for_agent(config, version)

    assert signature != "placeholder"
    assert not signature.startswith("placeholder_")
    assert len(signature) == 64
    assert verify_signature({"v": version, "c": config}, signature, secret.encode())
    assert not verify_signature({"v": version + 1, "c": config}, signature, secret.encode())


def test_admin_config_endpoint_has_no_placeholder_signature_code():
    import inspect

    source = inspect.getsource(get_agent_config)

    assert "_sign_config_for_agent" in source
    assert "placeholder" not in source
