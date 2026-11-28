from sqlalchemy import Column, ForeignKey, Integer, LargeBinary, MetaData, String, Table

metadata = MetaData()
accounts = Table(
    "client_accounts", metadata,
    Column("user_id", String(36), primary_key=True),
    Column("username", String(48), nullable=False, unique=True),
    Column("password_hash", String(256), nullable=False),
    Column("active_version", Integer, nullable=False),
)
keys = Table(
    "client_keys", metadata,
    Column("user_id", String(36), ForeignKey("client_accounts.user_id"), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("public_context", LargeBinary, nullable=False),
    Column("signing_public_key", LargeBinary, nullable=False),
    Column("salt", LargeBinary, nullable=False),
    Column("wrap_nonce", LargeBinary, nullable=False),
    Column("wrapped", LargeBinary, nullable=False),
    Column("revoked_at", Integer, nullable=True),
)
sessions = Table(
    "client_sessions", metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("csrf_hash", String(64), nullable=False),
    Column("user_id", String(36), ForeignKey("client_accounts.user_id"), nullable=False),
    Column("expires_at", Integer, nullable=False, index=True),
)
limits = Table(
    "client_rate_limits", metadata,
    Column("bucket", String(64), primary_key=True),
    Column("window", Integer, nullable=False),
    Column("attempts", Integer, nullable=False),
)
