
from collections.abc import Sequence
from functools import lru_cache
import math
import os
import threading

from src.config import (
    GEMINI_EMBEDDING_MODEL,
    SUPPORTED_EMBEDDING_DIMENSIONS,
    settings,
)

_MODEL_LOCK = threading.Lock()


class GeminiEmbeddings:
    """Thread-safe Google GenAI embedding wrapper for 384-d gemini-embedding-2."""

    def __init__(
        self,
        api_key: str | None = None,
        model_name: str = GEMINI_EMBEDDING_MODEL,
        dimensions: int = SUPPORTED_EMBEDDING_DIMENSIONS,
        timeout_ms: int = 15_000,
        batch_size: int = 50,
    ) -> None:
        resolved_key = (
            api_key
            if api_key is not None
            else (settings.GEMINI_API_KEY or os.environ.get("GEMINI_API_KEY", ""))
        )
        if not isinstance(resolved_key, str) or not resolved_key.strip():
            raise RuntimeError("GEMINI_API_KEY is not configured.")

        self._api_key = resolved_key.strip()
        self.model_name = model_name
        self.dimensions = dimensions
        self.timeout_ms = timeout_ms
        self.batch_size = max(1, int(batch_size))
        self._client = None
        self._client_lock = threading.Lock()

    def _get_client(self):
        if self._client is not None:
            return self._client
        with self._client_lock:
            if self._client is None:
                from google import genai
                from google.genai import types

                self._client = genai.Client(
                    api_key=self._api_key,
                    http_options=types.HttpOptions(timeout=self.timeout_ms),
                )
        return self._client

    def _validate_and_normalize(self, raw_values: Sequence[float]) -> list[float]:
        if not isinstance(raw_values, Sequence) or isinstance(raw_values, (str, bytes)):
            raise RuntimeError("Gemini returned an invalid embedding vector format.")

        if len(raw_values) != self.dimensions:
            raise ValueError(
                "Embedding dimension mismatch. "
                f"Expected {self.dimensions}, received {len(raw_values)}."
            )

        vector: list[float] = []
        sq_sum = 0.0
        for value in raw_values:
            numeric = float(value)
            if not math.isfinite(numeric):
                raise ValueError("Gemini returned non-finite embedding values.")
            vector.append(numeric)
            sq_sum += numeric * numeric

        norm = math.sqrt(sq_sum)
        if norm <= 0.0 or not math.isfinite(norm):
            raise ValueError("Gemini returned a zero-norm embedding vector.")

        if abs(norm - 1.0) > 1e-6:
            return [value / norm for value in vector]
        return vector

    def embed_query(self, text: str) -> list[float]:
        """Generate a 384-d unit-normalized query embedding."""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("A non-empty query string is required for embedding.")

        from google.genai import types

        client = self._get_client()
        response = client.models.embed_content(
            model=self.model_name,
            contents=text,
            config=types.EmbedContentConfig(output_dimensionality=self.dimensions),
        )
        embeddings = getattr(response, "embeddings", None)
        if not isinstance(embeddings, Sequence) or len(embeddings) != 1:
            raise RuntimeError("Gemini returned an unexpected query embedding count.")

        return self._validate_and_normalize(embeddings[0].values)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Generate 384-d unit-normalized embeddings for a batch of document chunks."""
        if not isinstance(texts, Sequence) or isinstance(texts, (str, bytes)) or not texts:
            raise ValueError("A non-empty list of document strings is required.")

        for item in texts:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Document chunks for embedding must be non-empty strings.")

        from google.genai import types

        client = self._get_client()
        config = types.EmbedContentConfig(output_dimensionality=self.dimensions)
        vectors: list[list[float]] = []

        for start in range(0, len(texts), self.batch_size):
            batch = texts[start : start + self.batch_size]
            # Wrap each text as a separate Content object so Gemini returns 1 vector per chunk.
            contents = [
                types.Content(parts=[types.Part.from_text(text=chunk)])
                for chunk in batch
            ]
            response = client.models.embed_content(
                model=self.model_name,
                contents=contents,
                config=config,
            )
            embeddings = getattr(response, "embeddings", None)
            if not isinstance(embeddings, Sequence) or len(embeddings) != len(batch):
                raise RuntimeError("Gemini returned an unexpected batch embedding count.")

            for emb in embeddings:
                vectors.append(self._validate_and_normalize(emb.values))

        return vectors


@lru_cache(maxsize=1)
def _get_cached_embedding_model():
    """Initialize and cache the configured embedding model (HuggingFace or Gemini)."""
    try:
        if settings.EMBEDDING_PROVIDER == "gemini":
            return GeminiEmbeddings(
                model_name=settings.EMBEDDING_MODEL,
                dimensions=settings.EMBEDDING_DIMENSIONS,
            )

        from langchain_huggingface import HuggingFaceEmbeddings

        print("Loading KRYPTRION embedding model...")

        embeddings = HuggingFaceEmbeddings(
            model_name=settings.EMBEDDING_MODEL,
            model_kwargs={
                "device": "cpu",
            },
            encode_kwargs={
                "normalize_embeddings": True,
            },
        )

        # Verify the actual model output dimensions.
        test_vector = embeddings.embed_query(
            "KRYPTRION cybersecurity knowledge retrieval"
        )

        if len(test_vector) != settings.EMBEDDING_DIMENSIONS:
            raise ValueError(
                "Embedding dimension mismatch. "
                f"Expected {settings.EMBEDDING_DIMENSIONS}, "
                f"received {len(test_vector)}."
            )

        print("Embedding model loaded successfully.")
        print(f"Embedding dimensions: {len(test_vector)}")

        return embeddings

    except Exception as error:
        raise RuntimeError(
            f"Failed to initialize the embedding model: {error}"
        ) from error


def get_embedding_model():
    """Return the cached embedding provider in a thread-safe manner."""
    with _MODEL_LOCK:
        return _get_cached_embedding_model()


get_embedding_model.cache_clear = _get_cached_embedding_model.cache_clear
get_embedding_model.cache_info = _get_cached_embedding_model.cache_info
