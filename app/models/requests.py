from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceFile(StrictModel):
    path: str = Field(min_length=1, max_length=240)
    content: str = Field(max_length=262144)


class ScanRequest(StrictModel):
    files: list[SourceFile] = Field(min_length=1, max_length=100)
    account_scope: bool = False


class InspectionRequest(StrictModel):
    region: str = Field(default="us-east-1", pattern=r"^[a-z]{2}(?:-[a-z0-9]+){1,3}-[0-9]+$", max_length=32)
    services: Annotated[list[Literal["s3", "ec2", "rds", "iam"]], Field(min_length=1, max_length=4)] = [
        "s3",
        "ec2",
        "rds",
        "iam",
    ]
