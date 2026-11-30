from pydantic import BaseModel, Field


class Parameter(BaseModel):
    name: str
    location: str = "query"  # path | query | header | body
    required: bool = False
    type: str = "string"


class Endpoint(BaseModel):
    """Normalized endpoint: every parser outputs this same shape."""

    method: str
    path: str
    base_url: str = ""
    summary: str = ""
    requires_auth: bool = False
    parameters: list[Parameter] = Field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"
