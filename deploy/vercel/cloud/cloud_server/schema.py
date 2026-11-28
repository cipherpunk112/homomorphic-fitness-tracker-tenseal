from sqlalchemy import (
    Column, Date, ForeignKey, ForeignKeyConstraint, Integer, LargeBinary,
    MetaData, String, Table, UniqueConstraint,
)

metadata = MetaData()
users = Table(
    "cloud_users", metadata,
    Column("user_id", String(36), primary_key=True),
    Column("active_version", Integer, nullable=False),
)
keys = Table(
    "cloud_keys", metadata,
    Column("user_id", String(36), ForeignKey("cloud_users.user_id"), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("public_context", LargeBinary, nullable=False),
    Column("signing_public_key", LargeBinary, nullable=False),
)
uploads = Table(
    "cloud_uploads", metadata,
    Column("user_id", String(36), primary_key=True),
    Column("day", Date, primary_key=True),
    Column("version", Integer, nullable=False),
    Column("nonce", String(36), nullable=False),
    Column("ciphertext", LargeBinary, nullable=False),
    Column("signature", LargeBinary, nullable=False),
    ForeignKeyConstraint(["user_id", "version"], ["cloud_keys.user_id", "cloud_keys.version"]),
    UniqueConstraint("user_id", "nonce"),
)
