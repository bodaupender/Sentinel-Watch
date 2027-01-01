"""WP-08 (SW-008): the transport must not advertise compression it does not do.

The agent configuration used to default to ``batching.compress: true`` while the
HTTP transport always sent uncompressed JSON with no ``Content-Encoding`` and
``"compressed": false`` in the payload. WP-08 removed the false control: the
option is rejected at load time, the transport no longer accepts a dead
``compress`` argument, and no request can claim an encoding it did not apply.

These tests pin the wire contract (bytes, headers, retry and idempotency) so the
inert flag cannot come back.
"""

import inspect
import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from sentinelwatch_agent.config import AgentConfig, BatchingConfig
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.http_client import HTTPClient, HTTPClientConfig


# ---------------------------------------------------------------------------
# Harness: a session that records exactly what would go on the wire
# ---------------------------------------------------------------------------


class _Response:
    def __init__(self, status: int = 200, text: str = '{"accepted": 1}'):
        self.status = status
        self._text = text
        self.headers = {}

    async def text(self) -> str:
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


class _Session:
    """Minimal aiohttp.ClientSession stand-in that captures request kwargs."""

    def __init__(self, statuses=None, text='{"accepted": 1}'):
        self.calls = []
        self._statuses = list(statuses or [200])
        self._text = text

    def request(self, method, url, json=None, data=None, headers=None, allow_redirects=True):
        assert allow_redirects is False
        self.calls.append(
            {
                "method": method,
                "url": url,
                "json": json,
                "data": data,
                "headers": dict(headers or {}),
            }
        )
        status = self._statuses.pop(0) if self._statuses else 200
        return _Response(status, self._text)


def _client(session: _Session, max_retries: int = 2) -> HTTPClient:
    client = HTTPClient(
        HTTPClientConfig(
            base_url="https://sentinel.example",
            max_retries=max_retries,
            retry_base_delay=0.001,
            retry_max_delay=0.002,
        )
    )
    client.set_agent_token("agent-token")

    async def fake_session():
        return session

    client._get_session = fake_session  # type: ignore[assignment]
    return client


def _batch(count: int = 1, sequence_start: int = 1, telemetry_type: str = "process"):
    records = [
        ProcessTelemetry(
            agent_id="agent-a",
            sequence=sequence_start + index,
            pid=100 + index,
            ppid=1,
            name="process.exe",
        )
        for index in range(count)
    ]
    return SimpleNamespace(
        agent_id="agent-a",
        telemetry_type=telemetry_type,
        records=records,
    )


def _body(call) -> bytes:
    assert isinstance(call["data"], (bytes, bytearray))
    return bytes(call["data"])


# ---------------------------------------------------------------------------
# 13. Configuration validation
# ---------------------------------------------------------------------------


class TestConfigurationValidation:
    def test_default_is_uncompressed(self):
        config = AgentConfig()
        assert config.batching.compress is False
        # The level key still parses so older configuration files load.
        assert config.batching.compression_level == 3

    def test_compress_true_is_rejected_with_an_actionable_message(self):
        with pytest.raises(ValidationError) as excinfo:
            BatchingConfig(compress=True)
        message = str(excinfo.value)
        assert "batching.compress=true is not supported" in message
        assert "Content-Encoding" in message
        assert "COMPRESSION_DESIGN.md" in message

        with pytest.raises(ValidationError):
            AgentConfig(batching={"compress": True})

    def test_compress_false_is_accepted(self):
        config = AgentConfig(batching={"compress": False})
        assert config.batching.compress is False

    @pytest.mark.parametrize("level", [0, 23])
    def test_out_of_range_level_is_still_rejected(self, level):
        with pytest.raises(ValidationError):
            BatchingConfig(compression_level=level)


# ---------------------------------------------------------------------------
# 1, 2, 3. Compression enabled / disabled and the actual wire payload
# ---------------------------------------------------------------------------


class TestWirePayload:
    @pytest.mark.asyncio
    async def test_compression_cannot_be_enabled_anywhere_in_the_send_path(self):
        """SW-008 regression: no dead ``compress`` switch may reappear."""
        signature = inspect.signature(HTTPClient.send_telemetry_batch)
        assert "compress" not in signature.parameters

        # Nor can a configuration document turn it on.
        with pytest.raises(ValidationError):
            AgentConfig(batching={"compress": True})

    @pytest.mark.asyncio
    async def test_disabled_mode_sends_the_existing_json_format(self):
        session = _Session()
        client = _client(session)

        response, error = await client.send_telemetry_batch(_batch(2))

        assert error is None
        assert response == {"accepted": 1}
        payload = json.loads(_body(session.calls[0]).decode("utf-8"))
        assert payload["agent_id"] == "agent-a"
        assert payload["telemetry_type"] == "process"
        assert payload["compressed"] is False
        assert payload["sequence"] == 1
        assert len(payload["batch"]) == 2

    @pytest.mark.asyncio
    async def test_wire_body_is_plain_utf8_json_not_compressed_bytes(self):
        session = _Session()
        client = _client(session)

        await client.send_telemetry_batch(_batch(1))
        body = _body(session.calls[0])

        assert body.startswith(b"{")
        assert body.endswith(b"}")
        # Compact separators are the documented serialisation of this transport.
        assert b", " not in body
        json.loads(body.decode("utf-8"))


# ---------------------------------------------------------------------------
# 4, 9. Headers: Content-Type correct, no bogus Content-Encoding
# ---------------------------------------------------------------------------


class TestHeaders:
    @pytest.mark.asyncio
    async def test_content_type_is_json_and_no_content_encoding_is_claimed(self):
        session = _Session()
        client = _client(session)

        await client.send_telemetry_batch(_batch(1))
        headers = {key.lower(): value for key, value in session.calls[0]["headers"].items()}

        assert headers["content-type"] == "application/json"
        assert "content-encoding" not in headers
        assert headers["authorization"] == "Bearer agent-token"

    @pytest.mark.asyncio
    async def test_request_without_compression_never_claims_zstd(self):
        """The old fallback stamped ``Content-Encoding: zstd`` on raw bodies."""
        session = _Session()
        client = _client(session)

        await client._request_with_retry(
            "POST",
            "https://sentinel.example/agent/v1/heartbeat",
            data=b'{"probe": true}',
            content_type="application/json",
        )
        headers = {key.lower(): value for key, value in session.calls[0]["headers"].items()}
        assert headers["content-type"] == "application/json"
        assert "content-encoding" not in headers

    @pytest.mark.asyncio
    async def test_explicit_content_encoding_is_still_forwarded(self):
        """A future real compressor must state its encoding explicitly."""
        session = _Session()
        client = _client(session)

        await client._request_with_retry(
            "POST",
            "https://sentinel.example/agent/v1/telemetry",
            raw_body=b"\x28\xb5\x2f\xfd",
            content_type="application/json",
            content_encoding="zstd",
        )
        headers = {key.lower(): value for key, value in session.calls[0]["headers"].items()}
        assert headers["content-encoding"] == "zstd"
        assert headers["content-type"] == "application/json"


# ---------------------------------------------------------------------------
# 6, 7. Empty, small and large payloads
# ---------------------------------------------------------------------------


class TestPayloadSizes:
    @pytest.mark.asyncio
    async def test_empty_batch(self):
        session = _Session()
        client = _client(session)

        await client.send_telemetry_batch(_batch(0))
        payload = json.loads(_body(session.calls[0]).decode("utf-8"))

        assert payload["batch"] == []
        assert payload["compressed"] is False
        assert payload["sequence"] == 0

    @pytest.mark.asyncio
    async def test_large_batch_stays_plain_json_and_under_the_backend_limit(self):
        """The backend caps batches at 1000 records; the agent default is 100."""
        from sentinelwatch_agent.config import BatchingConfig as _Batching

        assert _Batching().max_size <= 1000

        session = _Session()
        client = _client(session)
        batch = _batch(1000)

        await client.send_telemetry_batch(batch)
        body = _body(session.calls[0])
        payload = json.loads(body.decode("utf-8"))

        assert len(payload["batch"]) == 1000
        assert body.startswith(b"{")
        assert len(body) > 100_000
        headers = {key.lower(): value for key, value in session.calls[0]["headers"].items()}
        assert "content-encoding" not in headers


# ---------------------------------------------------------------------------
# 10, 11, 12. HTTP failures, retries and idempotency
# ---------------------------------------------------------------------------


class TestRetryAndIdempotency:
    @pytest.mark.asyncio
    async def test_http_400_is_not_retried(self):
        session = _Session(statuses=[400], text="bad request")
        client = _client(session)

        response, error = await client.send_telemetry_batch(_batch(1))

        assert response is None
        assert error is not None
        assert error.error_type == "HTTP400"
        assert error.is_recoverable is False
        assert len(session.calls) == 1

    @pytest.mark.asyncio
    async def test_http_500_is_retried_then_reported(self):
        session = _Session(statuses=[500, 500, 500], text="boom")
        client = _client(session, max_retries=2)

        response, error = await client.send_telemetry_batch(_batch(1))

        assert response is None
        assert error is not None
        assert error.is_recoverable is True
        assert len(session.calls) == 3

    @pytest.mark.asyncio
    async def test_temporary_failure_then_success_retries_the_identical_body(self):
        session = _Session(statuses=[500, 200])
        client = _client(session, max_retries=1)

        response, error = await client.send_telemetry_batch(_batch(3))

        assert error is None
        assert response == {"accepted": 1}
        assert len(session.calls) == 2
        # A retry must replay the same bytes: the backend deduplicates on the
        # record contents/sequence, so a re-serialised body could break that.
        assert _body(session.calls[0]) == _body(session.calls[1])
        assert session.calls[0]["headers"] == session.calls[1]["headers"]

    @pytest.mark.asyncio
    async def test_repeated_send_produces_identical_idempotent_payloads(self):
        session = _Session(statuses=[200, 200])
        client = _client(session)
        batch = _batch(2, sequence_start=7)

        await client.send_telemetry_batch(batch)
        await client.send_telemetry_batch(batch)

        assert _body(session.calls[0]) == _body(session.calls[1])
        payload = json.loads(_body(session.calls[1]).decode("utf-8"))
        assert payload["sequence"] == 7
        assert [record["sequence"] for record in payload["batch"]] == [7, 8]


# ---------------------------------------------------------------------------
# 14. Compatibility of the payload format
# ---------------------------------------------------------------------------


class TestPayloadCompatibility:
    @pytest.mark.asyncio
    async def test_document_keys_and_order_are_unchanged(self):
        session = _Session()
        client = _client(session)

        await client.send_telemetry_batch(_batch(1))
        body = _body(session.calls[0]).decode("utf-8")

        assert list(json.loads(body).keys()) == [
            "agent_id",
            "telemetry_type",
            "batch",
            "compressed",
            "sequence",
        ]
        # Field order is part of the observed wire format for existing consumers.
        assert body.index('"agent_id"') < body.index('"telemetry_type"')
        assert body.index('"telemetry_type"') < body.index('"batch"')
        assert body.index('"batch"') < body.index('"compressed"')


# ---------------------------------------------------------------------------
# 8. Invalid / unsupported compressed payloads
# ---------------------------------------------------------------------------


class TestCompressedPayloadsAreRefusedLocally:
    @pytest.mark.asyncio
    async def test_no_api_path_accepts_precompressed_bytes(self):
        """The agent cannot emit a compressed body, so it cannot emit a bad one.

        ``send_telemetry_batch`` takes a batch, not bytes, and compresses
        nothing; the only raw-body entry point requires an explicit
        ``content_encoding`` and is not used by telemetry.
        """
        signature = inspect.signature(HTTPClient.send_telemetry_batch)
        assert list(signature.parameters) == ["self", "batch"]

        source = inspect.getsource(HTTPClient.send_telemetry_batch)
        assert "zstandard" not in source
        assert "zstd" not in source
        assert "content_type=\"application/json\"" in source
