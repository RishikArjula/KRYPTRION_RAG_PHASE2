
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[1]

SUPPORTED_EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
GEMINI_EMBEDDING_MODEL = "gemini-embedding-2"
SUPPORTED_EMBEDDING_PROVIDERS = {"huggingface", "gemini"}
SUPPORTED_EMBEDDING_DIMENSIONS = 384

VALID_ROLES = {
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
}


class Settings(BaseSettings):
    """Central application configuration."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "KRYPTRION Role-Based RAG API"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_HOST: str = "127.0.0.1"
    API_PORT: int = Field(default=8000, ge=1, le=65535)

    # LLM provider
    LLM_PROVIDER: str = "groq"
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "openai/gpt-oss-120b"
    GEMINI_LLM_MODEL: str = "gemini-3.5-flash-lite"
    GEMINI_LLM_BACKUP_ENABLED: bool = True
    XAI_API_KEY: str = ""
    XAI_MODEL: str = "grok-3"
    LLM_TEMPERATURE: float = Field(default=0.0, ge=0.0, le=2.0)

    # Embeddings
    EMBEDDING_PROVIDER: str = "huggingface"
    EMBEDDING_MODEL: str = SUPPORTED_EMBEDDING_MODEL
    EMBEDDING_DIMENSIONS: int = SUPPORTED_EMBEDDING_DIMENSIONS
    GEMINI_API_KEY: str = ""

    # Document processing
    CHUNK_SIZE: int = Field(default=1000, gt=0)
    CHUNK_OVERLAP: int = Field(default=200, ge=0)

    SHARED_DATA_DIR: str = "data/shared"
    ROLE_DATA_DIR: str = "data/roles"

    # Supabase authentication
    SUPABASE_URL: str = ""
    SUPABASE_PUBLISHABLE_KEY: str = ""
    SUPABASE_JWKS_URL: str = ""
    SUPABASE_JWT_ISSUER: str = ""

    # Restricted ingestion connection.
    # Used only by the controlled document-submission workflow.
    SUPABASE_DB_URL: str = ""

    # Separate approval executor connection.
    # Backend-only; never expose to frontend code.
    SUPABASE_APPROVAL_DB_URL: str = ""

    # Dedicated read-only database connections.
    # Each account must remain restricted to its assigned role.
    RAG_SOC_READER_DB_URL: str = ""
    RAG_SECURITY_READER_DB_URL: str = ""
    RAG_IT_READER_DB_URL: str = ""
    RAG_ADMIN_READER_DB_URL: str = ""

    # Dedicated RAG storage
    RAG_SCHEMA: str = "rag"
    RAG_TABLE: str = "document_chunks"

    # FAISS backup configuration
    VECTOR_STORE_DIR: str = "storage/faiss"

    # Retrieval
    RETRIEVER_K: int = Field(default=10, gt=0)
    MAX_CONTEXT_CHUNKS: int = Field(default=4, gt=0)
    # pgvector cosine distance is lower for more relevant matches. Results
    # beyond this bound are not evidence and must not reach the LLM.
    RETRIEVER_MAX_DISTANCE: float = Field(default=0.8, ge=0.0, le=2.0)

    # API security
    CORS_ALLOW_ALL: bool = False
    CORS_ALLOWED_ORIGINS: str = ""
    RATE_LIMIT_ENABLED: bool = True
    CHAT_RATE_LIMIT_REQUESTS: int = Field(default=30, gt=0)
    CHAT_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, gt=0)
    ADMIN_RATE_LIMIT_REQUESTS: int = Field(default=60, gt=0)
    ADMIN_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, gt=0)
    READINESS_PROBE_TIMEOUT_SECONDS: float = Field(
        default=3.0, gt=0.0, le=30.0
    )
    READINESS_CACHE_TTL_SECONDS: float = Field(
        default=10.0, ge=0.0, le=300.0
    )

    @property
    def cors_origins(self) -> list[str]:
        """Return parsed explicit CORS origins without wildcards."""

        return self._parse_cors_origins(self.CORS_ALLOWED_ORIGINS)

    @staticmethod
    def _parse_cors_origins(raw_origins: str) -> list[str]:
        if not isinstance(raw_origins, str) or not raw_origins.strip():
            return []

        origins: list[str] = []
        for item in raw_origins.split(","):
            origin = item.strip()
            if not origin:
                continue
            if "*" in origin:
                raise ValueError(
                    "Wildcard '*' is not allowed in CORS_ALLOWED_ORIGINS."
                )

            parsed = urlparse(origin)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or "@" in parsed.netloc
                or parsed.path not in {"", "/"}
                or parsed.params
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "Each entry in CORS_ALLOWED_ORIGINS must be a valid "
                    "origin URL such as https://app.example.com."
                )

            normalized = f"{parsed.scheme}://{parsed.netloc}"
            if normalized not in origins:
                origins.append(normalized)

        return origins

    @field_validator("APP_ENV", "LLM_PROVIDER", mode="before")
    @classmethod
    def normalize_environment_values(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("EMBEDDING_PROVIDER", mode="before")
    @classmethod
    def normalize_embedding_provider(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("EMBEDDING_MODEL", mode="before")
    @classmethod
    def normalize_embedding_model(cls, value):
        if isinstance(value, str):
            return value.strip()
        return value

    @model_validator(mode="after")
    def validate_settings(self):
        if self.CHUNK_OVERLAP >= self.CHUNK_SIZE:
            raise ValueError(
                "CHUNK_OVERLAP must be smaller than CHUNK_SIZE."
            )

        if self.LLM_PROVIDER not in {"groq", "xai"}:
            raise ValueError(
                "LLM_PROVIDER must be either 'groq' or 'xai'."
            )

        if self.EMBEDDING_PROVIDER not in SUPPORTED_EMBEDDING_PROVIDERS:
            raise ValueError(
                "EMBEDDING_PROVIDER must be either 'huggingface' or 'gemini'."
            )

        if self.EMBEDDING_PROVIDER == "gemini":
            if self.EMBEDDING_MODEL == SUPPORTED_EMBEDDING_MODEL:
                self.EMBEDDING_MODEL = GEMINI_EMBEDDING_MODEL
            if self.EMBEDDING_MODEL != GEMINI_EMBEDDING_MODEL:
                raise ValueError(
                    "Unsupported Gemini embedding model for the current RAG database."
                )
        elif self.EMBEDDING_MODEL != SUPPORTED_EMBEDDING_MODEL:
            raise ValueError(
                "Unsupported embedding model for the current RAG database."
            )

        if self.EMBEDDING_DIMENSIONS != SUPPORTED_EMBEDDING_DIMENSIONS:
            raise ValueError(
                "EMBEDDING_DIMENSIONS must be 384 for the current RAG database."
            )

        parsed_origins = self._parse_cors_origins(self.CORS_ALLOWED_ORIGINS)

        if self.APP_ENV == "production":
            if self.DEBUG:
                raise ValueError(
                    "DEBUG must be False in production."
                )

            if self.CORS_ALLOW_ALL:
                raise ValueError(
                    "CORS_ALLOW_ALL must be False in production."
                )

            for origin in parsed_origins:
                if not origin.startswith("https://"):
                    raise ValueError(
                        "Production CORS_ALLOWED_ORIGINS must use https://."
                    )

        return self

    @property
    def shared_data_path(self) -> Path:
        return BASE_DIR / self.SHARED_DATA_DIR

    @property
    def role_data_path(self) -> Path:
        return BASE_DIR / self.ROLE_DATA_DIR

    @property
    def vector_store_path(self) -> Path:
        return BASE_DIR / self.VECTOR_STORE_DIR

    def get_reader_connection(self, role: str) -> str:
        """Return only the dedicated reader connection for a valid role."""

        if not isinstance(role, str):
            raise ValueError("A valid application role is required.")

        normalized_role = role.strip().lower()

        if normalized_role not in VALID_ROLES:
            raise ValueError("Invalid application role.")

        role_connections = {
            "soc_analyst": self.RAG_SOC_READER_DB_URL,
            "security_engineer": self.RAG_SECURITY_READER_DB_URL,
            "it_operations": self.RAG_IT_READER_DB_URL,
            "super_admin": self.RAG_ADMIN_READER_DB_URL,
        }

        connection_url = role_connections[normalized_role]

        if not isinstance(connection_url, str) or not connection_url.strip():
            raise RuntimeError(
                "The database reader connection for this role is not configured."
            )

        return connection_url.strip()


settings = Settings()


def print_configuration() -> None:
    """Display non-sensitive application configuration."""

    print("\nKRYPTRION RAG Configuration")
    print("-" * 45)
    print(f"Application: {settings.APP_NAME}")
    print(f"Environment: {settings.APP_ENV}")
    print(f"LLM Provider: {settings.LLM_PROVIDER}")
    print(f"Backup LLM Model: {settings.GEMINI_LLM_MODEL}")
    print(f"Embedding Model: {settings.EMBEDDING_MODEL}")
    print(f"Embedding Dimensions: {settings.EMBEDDING_DIMENSIONS}")
    print(f"Chunk Size: {settings.CHUNK_SIZE}")
    print(f"Chunk Overlap: {settings.CHUNK_OVERLAP}")
    print(f"RAG Schema: {settings.RAG_SCHEMA}")
    print(f"RAG Table: {settings.RAG_TABLE}")
    print("-" * 45)
