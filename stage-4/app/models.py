from typing import Any, List, Optional, Dict
from pydantic import BaseModel

# Pydantic models are light; most validation is manual to satisfy strict spec behavior.

class Team(BaseModel):
    team_id: str
    token: str

class Deployment(BaseModel):
    deployment_id: str
    team_id: str
    criticality: int
    windows: List[int]
