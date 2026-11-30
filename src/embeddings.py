
from functools import lru_cache

from langchain_huggingface import HuggingFaceEmbeddings

from src.config import settings


@lru_cache(maxsize=1)
def get_embedding_model() -> HuggingFaceEmbeddings:
    """
    Load and cache the configured sentence-transformer model.
    """

    try:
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
