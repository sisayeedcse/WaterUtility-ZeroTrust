from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL: str = "postgresql://appuser:WaterZeroTrustDB_Lab2026!@db:5432/water_utility_db"
    KEYCLOAK_REALM: str = "water-utility"
    KEYCLOAK_JWKS_URL: str = "http://keycloak:8080/realms/water-utility/protocol/openid-connect/certs"
    KEYCLOAK_EXPECTED_ISSUERS: str = (
        "http://localhost:8080/realms/water-utility,"
        "http://keycloak:8080/realms/water-utility,"
        "https://localhost/auth/realms/water-utility"
    )
    PROXY_SHARED_SECRET: str = "InternalNginxFastAPI_TrustSecret_Lab2026!"

    OPA_URL: str = "http://opa:8181"
    ML_SERVICE_URL: str = "http://ml-service:8001"
    ML_RISK_TIMEOUT_SECONDS: float = 1.5
    ML_RISK_MAX_STALE_SECONDS: int = 30

    # Active evaluation mode: B0 | B1 | B2_COARSE | B2 | B3
    EVAL_MODE: str = "B2"

    CA_CERT_PATH: str = "/app/pki/ca/ca_cert.pem"
    CA_KEY_PATH: str = "/app/pki/ca/ca_private.key"
    CA_CRL_PATH: str = "/app/pki/ca/ca.crl"
    PKI_MANIFEST_PATH: str = "/app/pki/manifest.json"

    @property
    def expected_issuers_list(self) -> list[str]:
        return [s.strip() for s in self.KEYCLOAK_EXPECTED_ISSUERS.split(",") if s.strip()]


settings = Settings()
