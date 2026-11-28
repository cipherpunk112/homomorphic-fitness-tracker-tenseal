from datetime import date
from typing import Annotated

from pydantic import Field, SecretStr

from common.bfv import MAX_DAILY_STEPS
from common.protocol import Model, Version

Username = Annotated[str, Field(min_length=3, max_length=48, pattern=r"^[a-zA-Z0-9_.-]+$")]
Password = Annotated[SecretStr, Field(min_length=12, max_length=128)]


class Login(Model):
    username: Username
    password: Password


class Registration(Login):
    passphrase: Password


class Unlock(Model):
    passphrase: Password


class DailySteps(Unlock):
    day: date
    steps: Annotated[int, Field(strict=True, ge=0, le=MAX_DAILY_STEPS)]


class Rotate(Unlock):
    expected_version: Version
