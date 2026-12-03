from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator


class LoginConfig(BaseModel):
    path: str = "/identity/api/auth/login"
    username_field: str = "email"
    password_field: str = "password"
    token_field: str = "token"


class UserCreds(BaseModel):
    username: str
    password: str


class Config(BaseModel):
    base_url: str
    login: LoginConfig = Field(default_factory=LoginConfig)
    users: dict[str, UserCreds]

    @field_validator("base_url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")


def load_config(path: str | Path = "config.yaml") -> Config:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Config file not found: {path}. Copy config.example.yaml to config.yaml first."
        )
    return Config.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
