"""Packaging checks for Flare integration default classifier and mapper."""

from __future__ import annotations

import json
import re
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent
INTEGRATION_YML = PACK_DIR / "Integrations/FlareExposureEventCollector/FlareExposureEventCollector.yml"
CLASSIFIER_PATH = PACK_DIR / "Classifiers/classifier-Flare_Exposure_Classifier.json"
MAPPER_PATH = PACK_DIR / "Classifiers/classifier-mapper-incoming-Flare_Incoming_Mapper.json"


def test_integration_yaml_points_at_packaged_classifier_and_mapper() -> None:
    text = INTEGRATION_YML.read_text(encoding="utf-8")
    assert re.search(r"^defaultclassifier:\s*Flare_Exposure_Classifier\s*$", text, re.M)
    assert re.search(r"^defaultmapperin:\s*Flare_Incoming_Mapper\s*$", text, re.M)


def test_classifier_and_mapper_ids_match_integration_defaults() -> None:
    classifier = json.loads(CLASSIFIER_PATH.read_text(encoding="utf-8"))
    mapper = json.loads(MAPPER_PATH.read_text(encoding="utf-8"))
    assert classifier["id"] == "Flare_Exposure_Classifier"
    assert mapper["id"] == "Flare_Incoming_Mapper"
    assert classifier["defaultIncidentType"] == "Flare Issue"
    assert "Flare Issue" in mapper["mapping"]


def test_only_one_flare_issue_classifier_and_mapper_packaged() -> None:
    classifiers_dir = PACK_DIR / "Classifiers"
    found_classifiers = []
    found_mappers = []
    paths = sorted(classifiers_dir.glob("classifier-Flare*.json")) + sorted(
        classifiers_dir.glob("classifier-mapper-*Flare*.json")
    )
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("type") == "classification":
            found_classifiers.append(payload["id"])
        elif payload.get("type") == "mapping-incoming":
            found_mappers.append(payload["id"])
    assert found_classifiers == ["Flare_Exposure_Classifier"]
    assert found_mappers == ["Flare_Incoming_Mapper"]


def test_new_instance_defaults_are_global_metadata_not_instance_specific() -> None:
    """
    XSIAM reads defaultclassifier/defaultmapperin from integration definition on each new instance.
    Packaging must ship the referenced content; there is no first-instance-only hook in the integration code.
    """
    text = INTEGRATION_YML.read_text(encoding="utf-8")
    assert "defaultclassifier:" in text
    assert "defaultmapperin:" in text
    assert CLASSIFIER_PATH.is_file()
    assert MAPPER_PATH.is_file()