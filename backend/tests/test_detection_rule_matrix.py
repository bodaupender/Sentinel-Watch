"""Phase 3 detection-engine verification.

Covers every finding in the Phase 3 brief:

* SW-005 regex operator dispatch
* SW-006 Windows path comparison semantics
* SW-007 behavioural baseline (not a static allowlist)
* SW-011 telemetry/rule field contract
* SW-012 parser consumes or rejects every token
* SW-013 confidence, risk and evidence

The per-rule matrix at the bottom is executed against the real
``DetectionEngine``, so the results quoted in
``DETECTION_RULE_VERIFICATION_MATRIX.md`` are produced by this file.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.baseline import (
    BaselineStore,
    entity_key_for_source,
    process_entity_key,
    service_entity_key,
    startup_entity_key,
)
from sentinelwatch_backend.detection_rules.condition_evaluator import (
    ConditionEvaluationError,
    ConditionEvaluator,
    extract_field_names,
    validate_condition,
)
from sentinelwatch_backend.detection_rules.rule_model import DetectionRule
from sentinelwatch_backend.detection_rules.windows_path import (
    expand_windows_env_vars,
    is_unquoted_path_with_spaces,
    is_windows_path_equal,
    is_windows_path_within,
    normalize_windows_path,
)

RULES_BY_ID: Dict[str, DetectionRule] = {rule.rule_id: rule for rule in ALL_RULES}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def make_rule(rule_id: str, condition: str, **kwargs: Any) -> DetectionRule:
    payload: Dict[str, Any] = {
        "rule_id": rule_id,
        "rule_name": f"Test {rule_id}",
        "description": "test rule",
        "category": "process",
        "severity": "medium",
        "confidence": 60.0,
        "condition": condition,
    }
    payload.update(kwargs)
    return DetectionRule(**payload)


def evaluate_one(rule: DetectionRule, telemetry: Dict[str, Any]) -> bool:
    engine = DetectionEngine([rule])
    return bool(engine.evaluate(telemetry))


def trigger_ids(
    engine: DetectionEngine,
    telemetry: Dict[str, Any],
    agent_id: Optional[str] = None,
) -> List[str]:
    return [result.rule_id for result in engine.evaluate_batch([telemetry], agent_id=agent_id)]


@pytest.fixture()
def seeded_process_baseline():
    """Engine whose baseline already knows one process, ready to detect new ones."""
    store = BaselineStore()
    engine = DetectionEngine(ALL_RULES, baseline=store)
    engine.evaluate_batch(
        [{"source": "process", "process_name": "explorer.exe",
          "process_exe": r"C:\Windows\explorer.exe", "process_username": "me"}],
        agent_id="agent-1",
    )
    return engine, store


# ---------------------------------------------------------------------------
# SW-005 / SW-012: regex dispatch, parser completeness
# ---------------------------------------------------------------------------


class TestRegexOperatorDispatch:
    def test_regex_match_is_true(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate(
            r'process_exe matches regex "(?i)\\temp\\"',
            {"process_exe": r"C:\Temp\evil.exe"},
        ) is True

    def test_regex_non_match_is_false(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate(
            r'process_exe matches regex "(?i)\\temp\\"',
            {"process_exe": r"C:\Windows\System32\cmd.exe"},
        ) is False

    def test_regex_operand_is_not_swallowed_by_binary_dispatch(self):
        """A bare ``a matches regex b`` node must evaluate, never return a tuple."""

        evaluator = ConditionEvaluator()
        # If dispatch fell through, the raw tuple would be truthy and this would
        # wrongly be True.
        assert evaluator.evaluate(
            'process_name matches regex "^evil$"', {"process_name": "good.exe"}
        ) is False

    def test_regex_combines_with_boolean_operators(self):
        evaluator = ConditionEvaluator()
        telemetry = {"process_exe": r"C:\Temp\a.exe", "process_name": "a.exe"}
        assert evaluator.evaluate(
            'process_exe matches regex "(?i)temp" and process_name == "a.exe"', telemetry
        ) is True
        assert evaluator.evaluate(
            'process_exe matches regex "(?i)temp" and process_name == "b.exe"', telemetry
        ) is False
        assert evaluator.evaluate(
            'process_exe matches regex "(?i)nowhere" or process_name == "a.exe"', telemetry
        ) is True

    def test_inline_flags_are_honoured_and_not_forced_globally(self):
        """Case folding must come from the pattern, not from a hidden flag."""

        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('a matches regex "^ABC$"', {"a": "abc"}) is False
        assert evaluator.evaluate('a matches regex "(?i)^ABC$"', {"a": "abc"}) is True

    def test_invalid_regex_raises_instead_of_silently_not_matching(self):
        evaluator = ConditionEvaluator()
        with pytest.raises(ConditionEvaluationError):
            evaluator.evaluate('a matches regex "("', {"a": "x"})

    def test_validate_rejects_invalid_regex_at_authoring_time(self):
        with pytest.raises(ConditionEvaluationError):
            validate_condition('a matches regex "(?P<"')

    def test_every_builtin_rule_condition_validates(self):
        for rule in ALL_RULES:
            if rule.condition:
                validate_condition(rule.condition)


class TestParserCompleteness:
    """SW-012: every token is consumed or rejected; nothing is silently dropped."""

    @pytest.mark.parametrize(
        "condition",
        [
            'a == 1 trailing junk',
            'a == 1)',
            'a in ["x"] junk',
            'a == 1 b == 2',
            'a ! b',
            '(a == 1) garbage',
        ],
    )
    def test_trailing_and_unknown_tokens_raise(self, condition):
        with pytest.raises(ConditionEvaluationError):
            ConditionEvaluator().evaluate(condition, {"a": 1, "b": 2})

    @pytest.mark.parametrize(
        "condition",
        [
            "(a == 1",
            "a == ",
            "a == 1 and",
            "()",
            "a in []",
            "not in [\"x\"]",
            "a matches regex",
            "a under",
            "\"unterminated",
        ],
    )
    def test_malformed_expressions_raise(self, condition):
        with pytest.raises(ConditionEvaluationError):
            ConditionEvaluator().evaluate(condition, {"a": 1})

    def test_malformed_rule_never_evaluates_true_through_the_engine(self):
        rule = make_rule("BAD", 'process_name == "x" and')
        with pytest.raises(ConditionEvaluationError):
            DetectionEngine([rule]).evaluate({"process_name": "x"})

    def test_empty_condition_is_false_not_true(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate("", {"a": 1}) is False
        assert evaluator.evaluate("   ", {"a": 1}) is False

    def test_nested_expressions(self):
        evaluator = ConditionEvaluator()
        telemetry = {"a": "x", "b": "y", "c": 5}
        assert evaluator.evaluate(
            '(a == "x" and (b == "y" or b == "z")) and c > 3', telemetry
        ) is True
        assert evaluator.evaluate(
            'not (a == "x" and (b == "y" or b == "z"))', telemetry
        ) is False

    def test_missing_field_never_makes_inequality_true(self):
        """The classic missing-telemetry false positive."""

        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('process_username != "SYSTEM"', {}) is False
        assert evaluator.evaluate('process_username != "SYSTEM"', {"process_username": None}) is False
        assert evaluator.evaluate('not process_signature.is_signed', {}) is False
        # With the value actually recorded, the operators behave normally.
        assert evaluator.evaluate(
            "process_signature.is_signed == false",
            {"process_signature": {"is_signed": False}},
        ) is True

    def test_empty_string_is_a_value_not_an_absence(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('a == ""', {"a": ""}) is True

    def test_list_membership_is_case_insensitive(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('a in ["SVCHOST.EXE"]', {"a": "svchost.exe"}) is True

    def test_extract_field_names(self):
        fields = extract_field_names(
            'process_name in ["a"] and process_exe under "C:\\\\Windows"'
        )
        assert fields == ["process_name", "process_exe"]


# ---------------------------------------------------------------------------
# SW-006: Windows path semantics
# ---------------------------------------------------------------------------


class TestWindowsPathSemantics:
    def test_separators_and_case_are_normalised(self):
        assert is_windows_path_within(
            "C:/WINDOWS/System32/svchost.exe", r"C:\Windows\System32"
        )
        assert is_windows_path_equal(r"C:\Windows\System32", "c:/windows/system32/")

    def test_directory_boundary_is_enforced(self):
        assert is_windows_path_within(r"C:\Windows\System32\x.exe", r"C:\Windows\System32")
        # The naive prefix test this replaces answered True for both of these.
        assert not is_windows_path_within(r"C:\Windows10\x.exe", r"C:\Windows")
        assert not is_windows_path_within(r"C:\Windows_evil\x.exe", r"C:\Windows")
        assert not is_windows_path_within(r"C:\Windows\System32_evil\x.exe", r"C:\Windows\System32")

    def test_full_executable_path_is_not_a_directory_match(self):
        assert not is_windows_path_within(
            r"C:\Windows\System32\svchost.exe -k netsvcs", r"C:\Windows\System32\svchost.exe"
        )

    def test_drive_root_and_trailing_separators(self):
        assert is_windows_path_within(r"C:\anything\x.exe", "C:\\")
        assert normalize_windows_path("C:\\") == "C:\\"
        assert normalize_windows_path(r"C:\Windows\System32\\") == r"C:\Windows\System32"

    def test_unc_paths(self):
        assert is_windows_path_within(
            r"\\server\share\dir\x.exe", r"\\server\share\dir"
        )
        assert not is_windows_path_within(
            r"\\server\share2\x.exe", r"\\server\share"
        )
        assert normalize_windows_path(r"\\server\share\dir") == r"\\server\share\dir"

    def test_device_prefixes_are_stripped(self):
        assert is_windows_path_within(r"\\?\C:\Windows\x.exe", r"C:\Windows")

    def test_traversal_is_resolved(self):
        assert is_windows_path_within(
            r"C:\Windows\System32\..\System32\x.exe", r"C:\Windows\System32"
        )
        assert normalize_windows_path(r"C:\Windows\System32\..") == r"C:\Windows"

    def test_relative_paths_never_match_an_absolute_directory(self):
        assert not is_windows_path_within("svchost.exe", r"C:\Windows\System32")
        assert not is_windows_path_within(r"System32\svchost.exe", r"C:\Windows\System32")

    def test_environment_variables_expand(self, monkeypatch):
        monkeypatch.delenv("SystemRoot", raising=False)
        assert expand_windows_env_vars(r"%SystemRoot%\System32") == r"C:\Windows\System32"
        assert is_windows_path_within(
            r"%SystemRoot%\System32\x.exe", r"C:\Windows\System32"
        )
        monkeypatch.setenv("SystemRoot", r"D:\WIN")
        assert expand_windows_env_vars(r"%SystemRoot%\System32") == r"D:\WIN\System32"

    def test_unknown_environment_variable_is_left_verbatim(self):
        assert expand_windows_env_vars("%NOT_A_REAL_VAR%\\x") == "%NOT_A_REAL_VAR%\\x"

    def test_quoted_paths_compare_like_unquoted(self):
        assert is_windows_path_within(
            '"C:\\Program Files\\App\\svc.exe"', r"C:\Program Files\App"
        )

    def test_unquoted_service_path_semantics(self):
        # Directory component contains a space -> exploitable.
        assert is_unquoted_path_with_spaces(r"C:\Program Files\App\svc.exe") is True
        assert is_unquoted_path_with_spaces(r"C:\Program Files\App\svc.exe -x") is True
        # Quoted -> unambiguous.
        assert is_unquoted_path_with_spaces('"C:\\Program Files\\App\\svc.exe" -x') is False
        # Spaces only in the arguments -> not exploitable.
        assert is_unquoted_path_with_spaces(r"C:\Windows\system32\svchost.exe -k netsvcs") is False
        # No spaces at all.
        assert is_unquoted_path_with_spaces(r"C:\Windows\System32\svc.exe") is False
        # Non-strings never raise.
        assert is_unquoted_path_with_spaces(None) is False
        assert is_unquoted_path_with_spaces(1234) is False

    def test_under_operator_uses_boundary_semantics(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('p under "C:\\\\Windows"', {"p": r"C:\Windows10\a.exe"}) is False
        assert evaluator.evaluate('p not under "C:\\\\Windows"', {"p": r"C:\Windows10\a.exe"}) is True
        assert evaluator.evaluate('p under "C:\\\\Windows"', {"p": r"C:\Windows\a.exe"}) is True

    def test_under_operator_with_missing_path_is_false(self):
        evaluator = ConditionEvaluator()
        assert evaluator.evaluate('p under "C:\\\\Windows"', {}) is False
        assert evaluator.evaluate('p not under "C:\\\\Windows"', {}) is False


# ---------------------------------------------------------------------------
# SW-007: behavioural baseline
# ---------------------------------------------------------------------------


class TestBaselineMechanism:
    def test_first_snapshot_seeds_without_producing_new_entities(self):
        store = BaselineStore()
        outcome = store.observe_batch("a1", "process", ["x", "y", "z"])
        assert outcome.seeded_now is True
        assert outcome.new_keys == set()
        assert outcome.baseline_size == 3

    def test_later_snapshot_reports_only_unseen_entities(self):
        store = BaselineStore()
        store.observe_batch("a1", "process", ["x", "y"])
        outcome = store.observe_batch("a1", "process", ["x", "y", "z"])
        assert outcome.seeded_now is False
        assert outcome.new_keys == {"z"}

    def test_batches_are_isolated_per_agent(self):
        store = BaselineStore()
        store.observe_batch("a1", "process", ["x"])
        outcome = store.observe_batch("a2", "process", ["x"])
        assert outcome.seeded_now is True

    def test_growth_ratio_tracks_inventory_size(self):
        store = BaselineStore()
        store.observe_batch("a1", "startup", ["s1"])
        outcome = store.observe_batch("a1", "startup", ["s1", "s2", "s3"])
        assert outcome.growth_ratio == pytest.approx(3.0)

    def test_entity_expiry_and_bucket_pruning(self):
        store = BaselineStore(entity_ttl_seconds=10, bucket_ttl_seconds=20)
        store.observe_batch("a1", "process", ["x"], )
        # Age the bucket artificially.
        bucket = store._buckets[("a1", "process")]
        bucket.entities["x"] = 0.0
        bucket.observed_at = 0.0
        assert store.is_known("a1", "process", "x") is True
        store.prune(now=1000.0)
        assert store._buckets == {}

    def test_snapshot_round_trip(self, tmp_path):
        store = BaselineStore()
        store.observe_batch("a1", "service", ["svc"])
        store.observe_batch("a1", "service", ["svc", "new"])
        path = tmp_path / "baseline.json"
        store.save(str(path))

        restored = BaselineStore()
        assert restored.load(str(path)) is True
        # The restored baseline must not re-seed and must already know "svc".
        outcome = restored.observe_batch("a1", "service", ["svc"])
        assert outcome.seeded_now is False
        assert outcome.new_keys == set()

    def test_load_missing_file_is_false(self, tmp_path):
        assert BaselineStore().load(str(tmp_path / "absent.json")) is False

    def test_entity_keys_ignore_transient_identity(self):
        a = process_entity_key({"process_name": "a.exe", "process_exe": r"C:\a.exe",
                                "process_username": "u"})
        b = process_entity_key({"process_name": "a.exe", "process_exe": r"c:/A.EXE",
                                "process_username": "U"})
        assert a == b
        assert service_entity_key({"service_name": "Svc"}) == service_entity_key({"service_name": "svc"})
        assert startup_entity_key({"startup_name": "n", "source": "s", "command": "c"})

    def test_entity_key_for_source_dispatch(self):
        assert entity_key_for_source("eventlog", {}) is None
        assert entity_key_for_source("process", {}) is None

    # -- engine integration ---------------------------------------------
    def test_new_process_detected_and_repeat_suppressed(self):
        store = BaselineStore()
        engine = DetectionEngine([RULES_BY_ID["PR-010"]], baseline=store)
        first = {"source": "process", "process_name": "explorer.exe",
                 "process_exe": r"C:\Windows\explorer.exe", "process_username": "me",
                 "process_cmdline": "explorer.exe", "process_pid": 100}
        engine.evaluate_batch([first], agent_id="a1")  # seeds the baseline

        novel = {"source": "process", "process_name": "mimikatz.exe",
                 "process_exe": r"C:\Temp\mimikatz.exe", "process_username": "me",
                 "process_cmdline": "mimikatz.exe", "process_pid": 101}
        assert trigger_ids(engine, novel, agent_id="a1") == ["PR-010"]
        # Same process again -> known, no alert.
        assert trigger_ids(engine, novel, agent_id="a1") == []

    def test_baseline_marks_every_record_of_one_snapshot_consistently(self):
        store = BaselineStore()
        engine = DetectionEngine([RULES_BY_ID["PR-010"]], baseline=store)
        engine.evaluate_batch([{"source": "process", "process_name": "seed.exe",
                                "process_cmdline": "x", "process_username": "me",
                                "process_pid": 1}], agent_id="a1")

        snapshot = [
            {"source": "process", "process_name": "one.exe", "process_exe": r"C:\one.exe",
             "process_cmdline": "x", "process_username": "me", "process_pid": 2},
            {"source": "process", "process_name": "two.exe", "process_exe": r"C:\two.exe",
             "process_cmdline": "x", "process_username": "me", "process_pid": 3},
        ]
        results = engine.evaluate_batch(snapshot, agent_id="a1")
        assert {r.affected_entity for r in results} == {"one.exe", "two.exe"}

    def test_new_service_detected(self):
        store = BaselineStore()
        engine = DetectionEngine([RULES_BY_ID["SV-004"]], baseline=store)
        known = {"source": "service", "service_name": "Spooler",
                 "service_display_name": "Print Spooler", "service_binary_path": r"C:\Windows\System32\spoolsv.exe",
                 "service_start_type": "auto"}
        engine.evaluate_batch([known], agent_id="a1")
        assert trigger_ids(engine, known, agent_id="a1") == []

        novel = dict(known, service_name="EvilSvc", service_display_name="Evil")
        assert trigger_ids(engine, novel, agent_id="a1") == ["SV-004"]

    def test_new_startup_entry_detected(self):
        store = BaselineStore()
        engine = DetectionEngine([RULES_BY_ID["ST-002"]], baseline=store)
        # ST-002 covers sources outside the Run keys/startup folders handled by ST-001.
        known = {"source": "startup", "startup_source": "registry_winlogon",
                 "startup_name": "OneDrive", "startup_command": r"C:\OneDrive.exe",
                 "startup_user_context": "me"}
        engine.evaluate_batch([known], agent_id="a1")
        assert trigger_ids(engine, known, agent_id="a1") == []
        assert trigger_ids(engine, dict(known, startup_name="Persist"), agent_id="a1") == ["ST-002"]

    def test_no_baseline_means_baseline_rules_stay_silent(self):
        """Without a baseline the engine must not fall back to a static list."""

        engine = DetectionEngine([RULES_BY_ID["PR-010"], RULES_BY_ID["SV-004"], RULES_BY_ID["ST-002"]])
        assert engine.evaluate({"source": "process", "process_name": "anything.exe"}) == []

    def test_static_allowlist_no_longer_drives_unexpected_process_rule(self):
        """A process on the old hard-coded list must not be special-cased."""

        rule = RULES_BY_ID["PR-010"]
        assert "svchost.exe" not in (rule.condition or "")
        assert rule.condition.strip() == "is_new_process and not process_trusted_os_binary"


# ---------------------------------------------------------------------------
# SW-013: confidence, risk, evidence
# ---------------------------------------------------------------------------


class TestScoringAndEvidence:
    def _rule(self, **kwargs):
        payload = {
            "evidence_requirements": ["process_name", "process_exe"],
            "confidence": 70.0,
            "severity": "high",
            "mitre_techniques": ["T1059"],
        }
        payload.update(kwargs)
        return make_rule("SCORE", 'process_name == "evil.exe"', **payload)

    def test_confidence_is_not_silently_halved(self):
        engine = DetectionEngine([self._rule()])
        result = engine.evaluate({"process_name": "evil.exe", "process_exe": r"C:\evil.exe"})[0]
        # The old formula multiplied by an unset evidence_strength default of
        # 0.5, turning a 70% rule into 35% with no visible reason.
        assert result.confidence == 70.0

    def test_confidence_scales_with_measured_evidence_completeness(self):
        rule = make_rule(
            "PARTIAL",
            'process_name == "evil.exe"',
            evidence_requirements=["process_name", "process_exe"],
            confidence=80.0,
        )
        engine = DetectionEngine([rule])
        # Bypass the evidence gate to exercise the scoring path itself.
        completeness = engine._evidence_completeness(rule, {"process_name": "evil.exe"})
        assert completeness == 0.5
        assert engine._calculate_confidence(rule, {}, completeness) == 40.0

    def test_risk_never_exceeds_severity_ceiling_and_never_zero_when_matched(self):
        for severity, ceiling in (
            ("critical", 90.0), ("high", 70.0), ("medium", 50.0), ("low", 30.0), ("info", 10.0),
        ):
            rule = self._rule(severity=severity)
            engine = DetectionEngine([rule])
            result = engine.evaluate({"process_name": "evil.exe", "process_exe": r"C:\evil.exe"})[0]
            assert 0.0 < result.risk_score <= ceiling

    def test_risk_is_monotonic_in_confidence(self):
        rule = self._rule()
        engine = DetectionEngine([rule])
        low = engine._calculate_risk_score(rule, {}, confidence=20.0)
        high = engine._calculate_risk_score(rule, {}, confidence=95.0)
        assert low < high

    def test_evidence_comes_from_the_matched_telemetry(self):
        engine = DetectionEngine([self._rule()])
        telemetry = {
            "source": "process",
            "process_name": "evil.exe",
            "process_exe": r"C:\Temp\evil.exe",
            "agent_id": "agent-7",
            "sequence": 12,
        }
        result = engine.evaluate(telemetry)[0]
        assert result.evidence is not None
        fields = result.evidence["fields"]
        assert fields["process_name"] == "evil.exe"
        assert fields["process_exe"] == r"C:\Temp\evil.exe"
        assert result.evidence["rule_id"] == "SCORE"
        assert result.evidence["telemetry_source"] == "process"
        assert result.evidence["agent_id"] == "agent-7"
        assert result.evidence["sequence"] == 12

    def test_evidence_is_never_empty_and_records_missing_requirements(self):
        rule = make_rule(
            "EV",
            'process_name == "evil.exe"',
            evidence_requirements=["process_name", "process_exe"],
        )
        engine = DetectionEngine([rule])
        evidence = engine._generate_evidence(rule, {"process_name": "evil.exe"})
        assert evidence["fields"] == {"process_name": "evil.exe"}
        assert evidence["missing_fields"] == ["process_exe"]

    def test_affected_entity_and_description_are_populated(self):
        engine = DetectionEngine([self._rule()])
        result = engine.evaluate(
            {"source": "process", "process_name": "evil.exe", "process_exe": r"C:\evil.exe"}
        )[0]
        assert result.affected_entity == "evil.exe"
        assert "evil.exe" in result.description

    def test_evidence_values_are_truncated(self):
        rule = make_rule(
            "LONG",
            'process_name == "evil.exe"',
            evidence_requirements=["process_cmdline"],
        )
        engine = DetectionEngine([rule])
        result = engine.evaluate(
            {"source": "process", "process_name": "evil.exe", "process_cmdline": "x" * 5000}
        )[0]
        value = result.evidence["fields"]["process_cmdline"]
        assert value.endswith("...[truncated]")
        assert len(value) < 5000


# ---------------------------------------------------------------------------
# SW-011: telemetry / rule field contract
# ---------------------------------------------------------------------------


class TestFieldContract:
    def test_process_signature_is_not_invented_when_absent(self):
        engine = DetectionEngine([])
        norm = engine._normalize_telemetry(
            {"source": "process", "process_name": "a.exe"}, "process"
        )
        assert "process_signature" not in norm

    def test_process_signature_maps_from_nested_signature(self):
        engine = DetectionEngine([])
        norm = engine._normalize_telemetry(
            {"source": "process", "process_name": "a.exe", "signature": {"is_signed": 0}},
            "process",
        )
        assert norm["process_signature"] == {"is_signed": False}
        assert norm["process_signature_verified"] is True

    def test_unverified_signature_is_not_treated_as_unsigned(self):
        """A stub signature check must not manufacture 'unsigned' findings."""

        engine = DetectionEngine([RULES_BY_ID["PR-006"]])
        stubbed = {
            "source": "process",
            "process_name": "tool.exe",
            "process_exe": r"C:\tools\tool.exe",
            "signature": {
                "is_signed": False,
                "verification_error": "Signature verification not fully implemented",
            },
            "process_username": "SYSTEM",
            "process_integrity_level": "System",
        }
        assert engine.evaluate(stubbed) == []

        verified = dict(stubbed, signature={"is_signed": False})
        assert [r.rule_id for r in engine.evaluate(verified)] == ["PR-006"]

    def test_service_audit_flags_map_to_canonical_fields(self):
        engine = DetectionEngine([])
        norm = engine._normalize_telemetry(
            {
                "source": "service",
                "service_name": "S",
                "service_binary_path": r"C:\App\svc.exe",
                "config_audit": {
                    "binary_writable_by_user": True,
                    "directory_writable_by_user": False,
                    "is_path_quoted": False,
                },
            },
            "service",
        )
        assert norm["service_binary_writable"] is True
        assert norm["service_directory_writable"] is False
        assert norm["service_path_quoted"] is False
        assert norm["service_binary_path_unquoted_with_spaces"] is False

    def test_rule_references_only_fields_with_a_producer(self):
        """Every field a rule reads must appear in the documented contract."""

        contract = {
            "process_system_path_mismatch", "inventory_change", "service_image_risky", "failed_auth_burst", "event_log_event_id", "event_log_source",
            "service_name", "service_display_name", "service_binary_path",
            "service_binary_directory", "service_account", "service_start_type",
            "service_status", "service_binary_path_unquoted_with_spaces",
            "service_binary_writable", "service_directory_writable", "is_new_service",
            "service_trusted_os_binary", "service_signature", "service_signature_verified",
            "process_name", "process_exe", "process_exe_directory", "process_cmdline",
            "process_pid", "parent_pid", "parent_process_name", "parent_process_exe",
            "process_username", "process_integrity_level", "process_signature",
            "process_signature.is_signed", "process_signature.is_trusted",
            "process_signature_verified", "process_exe_user_writable",
            "process_exe_in_temp_dir", "process_exe_in_programdata",
            "process_trusted_os_binary", "process_trusted_signed_non_system",
            "is_new_process", "startup_source", "startup_name", "startup_entry",
            "startup_command", "startup_executable_path", "startup_user_context",
            "startup_signature_verified", "startup_signature_unsigned_verified",
            "startup_trusted_signature", "startup_trusted_os_binary",
            "startup_path_user_writable", "startup_path_in_programdata",
            "startup_path_windows", "startup_path_program_files", "startup_path_temp",
            "task_actions", "task_triggers", "task_action_lolbin", "task_managed_by_windows", "is_new_startup_entry",
            "inventory_growth_ratio", "observed_entity_count", "baseline_size",
        }
        for rule in ALL_RULES:
            if not rule.is_active():
                # Disabled correlation rules declare cross-event inputs that the
                # single-record contract does not provide; they are inert.
                continue
            for field in extract_field_names(rule.condition or ""):
                assert field in contract, f"{rule.rule_id} references unknown field {field}"
            for field in rule.evidence_requirements or []:
                assert field in contract, f"{rule.rule_id} requires unknown field {field}"


# ---------------------------------------------------------------------------
# Detection rule verification matrix
# ---------------------------------------------------------------------------

PROCESS_SYSTEM = {"source": "process", "process_name": "explorer.exe",
                  "process_exe": r"C:\Windows\explorer.exe", "process_username": "me"}


def _cases() -> List[Dict[str, Any]]:
    """One entry per built-in rule: positive, negative, missing, malformed."""

    return [
        {
            "rule_id": "SV-001",
            "positive": {"source": "service", "service_name": "VulnSvc",
                         "service_display_name": "Vulnerable",
                         "service_binary_path": r"C:\Program Files\My App\svc.exe"},
            "negative": {"source": "service", "service_name": "GoodSvc",
                         "service_display_name": "Good",
                         "service_binary_path": '"C:\\Program Files\\My App\\svc.exe"'},
            "missing": {"source": "service", "service_name": "NoPath"},
            "malformed": {"source": "service", "service_name": "Bad",
                          "service_binary_path": {"not": "a string"}},
        },
        {
            "rule_id": "SV-002",
            "positive": {"source": "service", "service_name": "W", "service_display_name": "W",
                         "service_binary_path": r"C:\App\svc.exe",
                         "config_audit": {"binary_writable_by_user": True}},
            "negative": {"source": "service", "service_name": "R", "service_display_name": "R",
                         "service_binary_path": r"C:\Windows\System32\svc.exe",
                         "config_audit": {"binary_writable_by_user": False}},
            "missing": {"source": "service", "service_name": "N"},
            "malformed": {"source": "service", "service_name": "M",
                          "service_binary_path": r"C:\App\svc.exe",
                          "config_audit": "not-a-dict"},
        },
        {
            "rule_id": "SV-003",
            "positive": {"source": "service", "service_name": "W", "service_display_name": "W",
                         "service_binary_path": r"C:\App\svc.exe",
                         "config_audit": {"directory_writable_by_user": True}},
            "negative": {"source": "service", "service_name": "R", "service_display_name": "R",
                         "service_binary_path": r"C:\Windows\System32\svc.exe",
                         "config_audit": {"directory_writable_by_user": False}},
            "missing": {"source": "service", "service_name": "N"},
            "malformed": {"source": "service", "service_name": "M",
                          "service_binary_path": 42,
                          "config_audit": {"directory_writable_by_user": True}},
        },
        {
            "rule_id": "SV-004",
            "positive": {"source": "service", "service_name": "EvilSvc",
                         "service_display_name": "Evil", "service_binary_path": r"C:\Temp\e.exe",
                         "service_start_type": "auto"},
            "negative": {"source": "service", "service_name": "Spooler",
                         "service_display_name": "Print Spooler",
                         "service_binary_path": r"C:\Windows\System32\spoolsv.exe",
                         "service_start_type": "auto"},
            "missing": {"source": "service"},
            "malformed": {"source": "service", "service_name": {"x": 1}},
            "baseline_source": "service",
            "baseline_seed": {"source": "service", "service_name": "Spooler",
                              "service_display_name": "Print Spooler",
                              "service_binary_path": r"C:\Windows\System32\spoolsv.exe",
                              "service_start_type": "auto"},
        },
        {
            "rule_id": "SV-005",
            "positive": {"source": "service", "service_name": "S", "service_display_name": "S",
                         "service_binary_path": r"C:\App\svc.exe",
                         "service_account": "CORP\\bob"},
            "negative": {"source": "service", "service_name": "S", "service_display_name": "S",
                         "service_binary_path": r"C:\App\svc.exe",
                         "service_account": "NT SERVICE\\EventLog"},
            "missing": {"source": "service", "service_name": "S"},
            "malformed": {"source": "service", "service_name": "S",
                          "service_account": ["a", "b"]},
        },
        {
            "rule_id": "PR-001",
            "positive": {"source": "process", "process_name": "svch0st.exe",
                         "process_exe": r"C:\Temp\svch0st.exe", "process_pid": 1, "parent_pid": 0},
            "negative": {"source": "process", "process_name": "lsass.exe",
                         "process_exe": r"C:\Windows\System32\lsass.exe",
                         "process_pid": 1, "parent_pid": 0},
            "missing": {"source": "process", "process_pid": 1, "parent_pid": 0},
            "malformed": {"source": "process", "process_name": "lsass.exe",
                          "process_exe": 12345, "process_pid": 1, "parent_pid": 0},
        },
        {
            "rule_id": "PR-002",
            "positive": {"source": "process", "parent_process_name": "WINWORD.EXE",
                         "process_name": "powershell.exe", "process_cmdline": "pwsh",
                         "process_pid": 10, "parent_pid": 9},
            "negative": {"source": "process", "parent_process_name": "explorer.exe",
                         "process_name": "powershell.exe", "process_cmdline": "pwsh",
                         "process_pid": 10, "parent_pid": 9},
            "missing": {"source": "process", "process_pid": 10, "parent_pid": 9},
            "malformed": {"source": "process", "parent_process_name": ["WINWORD.EXE"],
                          "process_name": "powershell.exe", "process_cmdline": "x",
                          "process_pid": 10, "parent_pid": 9},
        },
        {
            "rule_id": "PR-003",
            "positive": {"source": "process", "process_name": "powershell.exe",
                         "process_exe": r"C:\Users\me\AppData\powershell.exe",
                         "process_cmdline": "x", "process_username": "me"},
            "negative": {"source": "process", "process_name": "powershell.exe",
                         "process_exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                         "process_cmdline": "x", "process_username": "me"},
            "missing": {"source": "process"},
            "malformed": {"source": "process", "process_name": "powershell.exe",
                          "process_exe": None, "process_cmdline": "x", "process_username": "me"},
        },
        {
            "rule_id": "PR-004",
            "positive": {"source": "process", "process_name": "a.exe",
                         "process_exe": r"C:\Users\me\AppData\Local\Temp\a.exe",
                         "process_cmdline": "x", "process_pid": 3},
            "negative": {"source": "process", "process_name": "svchost.exe",
                         "process_exe": r"C:\Windows\System32\svchost.exe",
                         "process_cmdline": "x", "process_pid": 3},
            "missing": {"source": "process"},
            "malformed": {"source": "process", "process_name": "a.exe",
                          "process_exe": 12, "process_cmdline": "x", "process_pid": 3},
        },
        {
            "rule_id": "PR-005",
            "positive": {"source": "process", "process_name": "evil.exe",
                         "process_exe": r"C:\Temp\evil.exe",
                         "process_cmdline": "x", "process_pid": 4},
            "negative": {"source": "process", "process_name": "setup.exe",
                         "process_exe": r"C:\Temp\setup.exe",
                         "process_cmdline": "x", "process_pid": 4},
            "missing": {"source": "process"},
            "malformed": {"source": "process", "process_name": "evil.exe",
                          "process_exe": b"bytes", "process_cmdline": "x", "process_pid": 4},
        },
        {
            "rule_id": "PR-006",
            "positive": {"source": "process", "process_name": "tool.exe",
                         "process_exe": r"C:\tools\tool.exe",
                         "process_signature": {"is_signed": False},
                         "process_username": "SYSTEM", "process_integrity_level": "System"},
            "negative": {"source": "process", "process_name": "tool.exe",
                         "process_exe": r"C:\tools\tool.exe",
                         "process_signature": {"is_signed": True},
                         "process_username": "SYSTEM", "process_integrity_level": "System"},
            "missing": {"source": "process", "process_name": "tool.exe",
                        "process_exe": r"C:\tools\tool.exe",
                        "process_username": "SYSTEM", "process_integrity_level": "System"},
            "malformed": {"source": "process", "process_name": "tool.exe",
                          "process_exe": r"C:\tools\tool.exe",
                          "process_signature": "signed?",
                          "process_username": "SYSTEM", "process_integrity_level": "System"},
        },
        {
            "rule_id": "PR-007",
            "positive": {"source": "process", "process_name": "evil.exe",
                         "process_exe": r"C:\Temp\evil.exe", "process_integrity_level": "High",
                         "process_username": "me", "process_pid": 7},
            "negative": {"source": "process", "process_name": "svchost.exe",
                         "process_exe": r"C:\Windows\System32\svchost.exe",
                         "process_integrity_level": "System", "process_username": "SYSTEM",
                         "process_pid": 7},
            "missing": {"source": "process", "process_pid": 7},
            "malformed": {"source": "process", "process_name": "evil.exe",
                          "process_exe": r"C:\Temp\evil.exe",
                          "process_integrity_level": ["High"], "process_username": "me",
                          "process_pid": 7},
        },
        {
            "rule_id": "PR-008",
            "positive": {"source": "process", "process_name": "powershell.exe",
                         "process_cmdline": "powershell.exe -enc SQBFAFgA",
                         "process_pid": 8, "process_username": "me"},
            "negative": {"source": "process", "process_name": "notepad.exe",
                         "process_cmdline": r"notepad.exe C:\notes.txt",
                         "process_pid": 8, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 8},
            "malformed": {"source": "process", "process_name": "powershell.exe",
                          "process_cmdline": None, "process_pid": 8, "process_username": "me"},
        },
        {
            "rule_id": "PR-009",
            "positive": {"source": "process", "process_name": "svchost.exe",
                         "process_exe": r"C:\Temp\svchost.exe",
                         "process_username": "CORP\\bob"},
            "negative": {"source": "process", "process_name": "svchost.exe",
                         "process_exe": r"C:\Windows\System32\svchost.exe",
                         "process_username": "SYSTEM"},
            "missing": {"source": "process"},
            "malformed": {"source": "process", "process_name": "svchost.exe",
                          "process_exe": r"C:\Temp\svchost.exe",
                          "process_username": {"a": 1}},
            "baseline_source": "process",
            # Seed the same name/account the negative case uses, so the negative
            # case is genuinely "known and SYSTEM" rather than "new".
            "baseline_seed": {"source": "process", "process_name": "svchost.exe",
                              "process_exe": r"C:\Windows\System32\svchost.exe",
                              "process_username": "SYSTEM"},
        },
        {
            "rule_id": "PR-010",
            "positive": {"source": "process", "process_name": "novel.exe",
                         "process_exe": r"C:\Temp\novel.exe",
                         "process_username": "me", "process_cmdline": "x", "process_pid": 11},
            "negative": PROCESS_SYSTEM,
            "missing": {"source": "process"},
            "malformed": {"source": "process", "process_name": {"deep": 1},
                          "process_exe": 1, "process_username": "me",
                          "process_cmdline": "x", "process_pid": 11},
            "baseline_source": "process",
            "baseline_seed": PROCESS_SYSTEM,
        },
        {
            "rule_id": "PR-011",
            "positive": {"source": "process", "parent_process_name": "services.exe",
                         "process_name": "powershell.exe",
                         "process_cmdline": "powershell.exe -nop -w hidden",
                         "process_exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                         "process_pid": 12, "process_username": "SYSTEM"},
            "negative": {"source": "process", "parent_process_name": "explorer.exe",
                         "process_name": "powershell.exe", "process_cmdline": "powershell.exe",
                         "process_exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                         "process_pid": 12, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 12},
            "malformed": {"source": "process", "parent_process_name": ["services.exe"],
                          "process_name": "powershell.exe", "process_cmdline": "x",
                          "process_pid": 12},
        },
        {
            "rule_id": "PR-012",
            "positive": {"source": "process", "process_name": "rundll32.exe",
                         "process_cmdline": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 620 lsass.dmp full",
                         "process_exe": r"C:\Windows\System32\rundll32.exe",
                         "process_pid": 13, "process_username": "me"},
            "negative": {"source": "process", "process_name": "notepad.exe",
                         "process_cmdline": r"notepad.exe C:\notes.txt",
                         "process_exe": r"C:\Windows\System32\notepad.exe",
                         "process_pid": 13, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 13},
            "malformed": {"source": "process", "process_name": "x.exe",
                          "process_cmdline": 1234, "process_pid": 13},
        },
        {
            "rule_id": "PR-013",
            "positive": {"source": "process", "process_name": "vssadmin.exe",
                         "process_cmdline": "vssadmin.exe delete shadows /all /quiet",
                         "process_exe": r"C:\Windows\System32\vssadmin.exe",
                         "process_pid": 14, "process_username": "me"},
            "negative": {"source": "process", "process_name": "vssadmin.exe",
                         "process_cmdline": "vssadmin.exe list shadows",
                         "process_exe": r"C:\Windows\System32\vssadmin.exe",
                         "process_pid": 14, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 14},
            "malformed": {"source": "process", "process_name": "vssadmin.exe",
                          "process_cmdline": {"cmd": "vssadmin delete shadows"},
                          "process_pid": 14},
        },
        {
            "rule_id": "PR-014",
            "positive": {"source": "process", "process_name": "wevtutil.exe",
                         "process_cmdline": "wevtutil.exe cl Security",
                         "process_exe": r"C:\Windows\System32\wevtutil.exe",
                         "process_pid": 15, "process_username": "me"},
            "negative": {"source": "process", "process_name": "wevtutil.exe",
                         "process_cmdline": "wevtutil.exe qe Security /c:5",
                         "process_exe": r"C:\Windows\System32\wevtutil.exe",
                         "process_pid": 15, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 15},
            "malformed": {"source": "process", "process_name": "wevtutil.exe",
                          "process_cmdline": ["wevtutil", "cl"], "process_pid": 15},
        },
        {
            "rule_id": "PR-015",
            "positive": {"source": "process", "process_name": "psexec.exe",
                         "process_cmdline": "psexec.exe \\\\host2 -u admin cmd.exe",
                         "process_exe": r"C:\Tools\psexec.exe",
                         "process_pid": 16, "process_username": "admin"},
            "negative": {"source": "process", "process_name": "explorer.exe",
                         "process_cmdline": r"explorer.exe C:\Users",
                         "process_exe": r"C:\Windows\explorer.exe",
                         "process_pid": 16, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 16},
            "malformed": {"source": "process", "process_name": "psexec.exe",
                          "process_cmdline": None, "process_pid": 16},
        },
        {
            "rule_id": "PR-016",
            "positive": {"source": "process", "process_name": "nltest.exe",
                         "process_cmdline": "nltest.exe /domain_trusts",
                         "process_exe": r"C:\Windows\System32\nltest.exe",
                         "process_pid": 17, "process_username": "me"},
            "negative": {"source": "process", "process_name": "gpupdate.exe",
                         "process_cmdline": "gpupdate.exe /force",
                         "process_exe": r"C:\Windows\System32\gpupdate.exe",
                         "process_pid": 17, "process_username": "me"},
            "missing": {"source": "process", "process_pid": 17},
            "malformed": {"source": "process", "process_name": "nltest.exe",
                          "process_cmdline": {"args": "/domain_trusts"}, "process_pid": 17},
        },
        {
            "rule_id": "ST-001",
            "positive": {"source": "startup", "startup_source": "registry_run",
                         "startup_name": "Persist", "startup_command": r"C:\Temp\p.exe",
                         "startup_user_context": "me"},
            "negative": {"source": "startup", "startup_source": "registry_run",
                         "startup_name": "OneDrive", "startup_command": r"C:\OneDrive.exe",
                         "startup_user_context": "me"},
            "missing": {"source": "startup"},
            "malformed": {"source": "startup", "startup_source": "registry_run",
                          "startup_name": 5, "startup_command": r"C:\Temp\p.exe",
                          "startup_user_context": "me"},
            "baseline_source": "startup",
            "baseline_seed": {"source": "startup", "startup_source": "registry_run",
                              "startup_name": "OneDrive",
                              "startup_command": r"C:\OneDrive.exe",
                              "startup_user_context": "me"},
        },
        {
            "rule_id": "ST-002",
            "positive": {"source": "startup", "startup_source": "scheduled_task",
                         "startup_name": "NewTask", "startup_command": r"C:\Temp\t.exe",
                         "startup_user_context": "me"},
            "negative": {"source": "startup", "startup_source": "registry_run",
                         "startup_name": "OneDrive", "startup_command": r"C:\OneDrive.exe",
                         "startup_user_context": "me"},
            "missing": {"source": "startup"},
            "malformed": {"source": "startup", "startup_name": ["x"]},
            "baseline_source": "startup",
            "baseline_seed": {"source": "startup", "startup_source": "registry_run",
                              "startup_name": "OneDrive",
                              "startup_command": r"C:\OneDrive.exe",
                              "startup_user_context": "me"},
        },
        {
            "rule_id": "ST-003",
            "positive": {"source": "startup", "startup_source": "registry_run",
                         "startup_name": "T", "startup_command": r"C:\Temp\a.exe",
                         "startup_executable_path": r"C:\Users\me\AppData\Roaming\a.exe"},
            "negative": {"source": "startup", "startup_source": "registry_run",
                         "startup_name": "T", "startup_command": r"C:\Windows\notepad.exe",
                         "startup_executable_path": r"C:\Windows\notepad.exe"},
            "missing": {"source": "startup"},
            "malformed": {"source": "startup", "startup_source": "registry_run",
                          "startup_name": "T", "startup_command": r"C:\a.exe",
                          "startup_executable_path": 99},
        },
        {
            "rule_id": "ST-004",
            "positive": None,   # built explicitly: needs a grown inventory
            "negative": None,
            "missing": {"source": "startup"},
            "malformed": {"source": "startup", "startup_name": "x"},
            "special": "startup_growth",
        },
        {
            "rule_id": "ST-005",
            "positive": {"source": "startup", "startup_source": "scheduled_task",
                         "startup_name": "Task",
                         "startup_command": r"C:\Windows\System32\powershell.exe -enc AAAA",
                         "task_actions": r"C:\Windows\System32\powershell.exe -enc AAAA"},
            "negative": {"source": "startup", "startup_source": "scheduled_task",
                         "startup_name": "Task",
                         "startup_command": r"C:\Program Files\App\app.exe /update",
                         "task_actions": r"C:\Program Files\App\app.exe /update"},
            "missing": {"source": "startup"},
            "malformed": {"source": "startup", "startup_source": "scheduled_task",
                          "startup_name": "Task", "task_actions": {"x": 1}},
        },
        {
            "rule_id": "ST-006",
            "positive": {"source": "service", "service_name": "NewAutoSvc",
                         "service_display_name": "New", "service_start_type": "auto",
                         "service_binary_path": r"C:\Temp\a.exe"},
            "negative": {"source": "service", "service_name": "Spooler",
                         "service_display_name": "Print Spooler", "service_start_type": "auto",
                         "service_binary_path": r"C:\Windows\System32\spoolsv.exe"},
            "missing": {"source": "service"},
            "malformed": {"source": "service", "service_name": "S",
                          "service_start_type": ["auto"]},
            "baseline_source": "service",
            "baseline_seed": {"source": "service", "service_name": "Spooler",
                              "service_display_name": "Print Spooler",
                              "service_start_type": "auto",
                              "service_binary_path": r"C:\Windows\System32\spoolsv.exe"},
        },
    ]


ALL_CASES = _cases()


def _run_case(case: Dict[str, Any], telemetry: Dict[str, Any]) -> List[str]:
    rule = RULES_BY_ID[case["rule_id"]]
    store = BaselineStore()
    engine = DetectionEngine([rule], baseline=store)
    seed = case.get("baseline_seed")
    if seed is not None:
        engine.evaluate_batch([seed], agent_id="matrix-agent")
    return trigger_ids(engine, telemetry, agent_id="matrix-agent")


@pytest.mark.parametrize("case", ALL_CASES, ids=[c["rule_id"] for c in ALL_CASES])
class TestRuleMatrix:
    def test_positive_input_triggers(self, case):
        if case.get("special") == "startup_growth":
            rule = RULES_BY_ID[case["rule_id"]]
            engine = DetectionEngine([rule], baseline=BaselineStore())
            engine.evaluate_batch(
                [{"source": "startup", "startup_name": "one",
                  "startup_source": "registry_run", "startup_command": "c"}],
                agent_id="matrix-agent",
            )
            grown = [
                {"source": "startup", "startup_name": "one",
                 "startup_source": "registry_run", "startup_command": "c"},
                {"source": "startup", "startup_name": "two",
                 "startup_source": "registry_run", "startup_command": "c"},
                {"source": "startup", "startup_name": "three",
                 "startup_source": "registry_run",
                 "startup_command": r'"C:\Users\alice\AppData\Roaming\evil.exe" /run'},
            ]
            results = engine.evaluate_batch(grown, agent_id="matrix-agent")
            # One inventory-level fact, one alert: the three records report the
            # same growth ratio, so they collapse into a single finding.
            assert [r.rule_id for r in results] == ["ST-004"]
            assert results[0].evidence["fields"]["inventory_growth_ratio"] == pytest.approx(3.0)
            return
        assert _run_case(case, case["positive"]) == [case["rule_id"]]

    def test_negative_input_does_not_trigger(self, case):
        if case.get("special") == "startup_growth":
            rule = RULES_BY_ID[case["rule_id"]]
            engine = DetectionEngine([rule], baseline=BaselineStore())
            seed = [{"source": "startup", "startup_name": "one",
                     "startup_source": "registry_run", "startup_command": "c"}]
            engine.evaluate_batch(seed, agent_id="matrix-agent")
            assert engine.evaluate_batch(seed, agent_id="matrix-agent") == []
            return
        assert _run_case(case, case["negative"]) == []

    def test_missing_fields_do_not_trigger(self, case):
        assert _run_case(case, case["missing"]) == []

    def test_malformed_input_does_not_raise_or_trigger(self, case):
        assert _run_case(case, case["malformed"]) == []


class TestCorrelationRulesRemainDisabled:
    @pytest.mark.parametrize("rule_id", ["CR-001", "CR-002"])
    def test_correlation_rule_is_inactive_and_typed(self, rule_id):
        rule = RULES_BY_ID[rule_id]
        assert rule.is_active() is False
        assert rule.rule_type == "correlation"
        engine = DetectionEngine([rule])
        assert engine.evaluate({"service_name": "x", "process_name": "y"}) == []
