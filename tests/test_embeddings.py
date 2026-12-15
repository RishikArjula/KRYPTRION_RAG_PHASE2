"""Unit tests for configurable Gemini and HuggingFace embedding providers."""

import math
from types import SimpleNamespace

import pytest

from src.config import (
    GEMINI_EMBEDDING_MODEL,
    SUPPORTED_EMBEDDING_DIMENSIONS,
    SUPPORTED_EMBEDDING_MODEL,
    Settings,
)
from src.embeddings import GeminiEmbeddings, get_embedding_model


class _FakeModels:
    def __init__(self, norm_scale: float = 1.0, bad_dim: int | None = None, nan_val: bool = False):
        self.calls = []
        self.norm_scale = norm_scale
        self.bad_dim = bad_dim
        self.nan_val = nan_val

    def embed_content(self, model, contents, config):
        self.calls.append((model, contents, config))
        dim = self.bad_dim or getattr(config, "output_dimensionality", SUPPORTED_EMBEDDING_DIMENSIONS)
        count = len(contents) if isinstance(contents, list) else 1
        embeddings = []
        for idx in range(count):
            base = [0.0] * dim
            base[idx % dim] = self.norm_scale
            if self.nan_val:
                base[0] = float("nan")
            embeddings.append(SimpleNamespace(values=base))
        return SimpleNamespace(embeddings=embeddings)


def test_settings_default_preserves_minilm_and_gemini_selects_384():
    default_cfg = Settings()
    assert default_cfg.EMBEDDING_PROVIDER == "huggingface"
    assert default_cfg.EMBEDDING_MODEL == SUPPORTED_EMBEDDING_MODEL
    assert default_cfg.EMBEDDING_DIMENSIONS == 384

    gemini_cfg = Settings(EMBEDDING_PROVIDER="gemini", GEMINI_API_KEY="test-key-value")
    assert gemini_cfg.EMBEDDING_PROVIDER == "gemini"
    assert gemini_cfg.EMBEDDING_MODEL == GEMINI_EMBEDDING_MODEL
    assert gemini_cfg.EMBEDDING_DIMENSIONS == 384

    with pytest.raises(ValueError, match="EMBEDDING_PROVIDER"):
        Settings(EMBEDDING_PROVIDER="unknown_provider")


def test_gemini_embeddings_query_documents_normalization_and_batching():
    emb = GeminiEmbeddings(api_key="test-key-value", batch_size=2)
    fake_models = _FakeModels(norm_scale=3.0)
    emb._client = SimpleNamespace(models=fake_models)

    q_vec = emb.embed_query("What are SOC Analyst responsibilities?")
    assert len(q_vec) == 384
    assert all(math.isfinite(x) for x in q_vec)
    assert math.isclose(math.sqrt(sum(x * x for x in q_vec)), 1.0, rel_tol=1e-6)
    assert fake_models.calls[0][0] == GEMINI_EMBEDDING_MODEL
    assert fake_models.calls[0][1] == "What are SOC Analyst responsibilities?"

    docs = ["Chunk one", "Chunk two", "Chunk three"]
    doc_vecs = emb.embed_documents(docs)
    assert len(doc_vecs) == 3
    for vec in doc_vecs:
        assert len(vec) == 384
        assert all(math.isfinite(x) for x in vec)
        assert math.isclose(math.sqrt(sum(x * x for x in vec)), 1.0, rel_tol=1e-6)

    # Batch size 2 splits 3 docs into 2 API calls with separate Content objects.
    assert len(fake_models.calls) == 3
    assert isinstance(fake_models.calls[1][1], list)
    assert len(fake_models.calls[1][1]) == 2
    assert len(fake_models.calls[2][1]) == 1


def test_gemini_embeddings_rejects_invalid_inputs_and_bad_outputs(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("src.embeddings.settings.GEMINI_API_KEY", "")
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        GeminiEmbeddings()

    emb = GeminiEmbeddings(api_key="test-key-value")
    with pytest.raises(ValueError, match="non-empty"):
        emb.embed_query("   ")
    with pytest.raises(ValueError, match="non-empty"):
        emb.embed_documents([])
    with pytest.raises(ValueError, match="non-empty"):
        emb.embed_documents(["valid", "  "])

    emb._client = SimpleNamespace(models=_FakeModels(bad_dim=768))
    with pytest.raises(ValueError, match="dimension mismatch"):
        emb.embed_query("dimension check")

    emb._client = SimpleNamespace(models=_FakeModels(nan_val=True))
    with pytest.raises(ValueError, match="non-finite"):
        emb.embed_query("nan check")


def test_get_embedding_model_provider_dispatch_and_caching(monkeypatch):
    get_embedding_model.cache_clear()
    try:
        monkeypatch.setattr("src.embeddings.settings.EMBEDDING_PROVIDER", "gemini")
        monkeypatch.setattr("src.embeddings.settings.EMBEDDING_MODEL", GEMINI_EMBEDDING_MODEL)
        monkeypatch.setattr("src.embeddings.settings.GEMINI_API_KEY", "test-key-value")
        m1 = get_embedding_model()
        m2 = get_embedding_model()
        assert isinstance(m1, GeminiEmbeddings)
        assert m1 is m2
    finally:
        get_embedding_model.cache_clear()


def test_gemini_embeddings_default_timeout_ms_and_timeout_error():
    emb = GeminiEmbeddings(api_key="test-key-value")
    assert emb.timeout_ms == 10_000

    class _TimeoutModels:
        def embed_content(self, **_kwargs):
            raise TimeoutError("Embedding request timed out")

    emb._client = SimpleNamespace(models=_TimeoutModels())
    with pytest.raises(TimeoutError):
        emb.embed_query("What is phishing?")
