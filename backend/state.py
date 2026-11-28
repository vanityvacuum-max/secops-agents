import operator
from typing import Annotated, TypedDict

class SecState(TypedDict, total=False):
    log_paths: list[str]                                   # input
    target_dir: str                                        # input: app to scan
    findings: Annotated[list[dict], operator.add]          # both first agents append here
    intel: dict                                            # finding id -> {in_kev, epss}
    correlations: list[dict]                               # attack in logs <-> weakness in code
    plan: str                                              # markdown response plan
    compliance: list[dict]                                 # control status rows
