"""Bounded import adapters for a deliberately small CycloneDX/SPDX JSON subset."""

from typing import Literal

from pydantic import Field, ValidationError

from .api import Model, Name, Target
from .sbom import Component, Inventory


class StandardInventory(Model):
    target: Target
    source: Name
    format: Literal["cyclonedx", "spdx"]
    document: dict = Field(max_length=50)


def _license(value):
    if not isinstance(value, str):
        return None
    try:
        return Component(purl="pkg:generic/example@1", license=value).license
    except ValidationError:
        return None


def convert(data: StandardInventory):
    doc = data.document
    if data.format == "cyclonedx":
        if doc.get("bomFormat") != "CycloneDX":
            raise ValueError("Expected CycloneDX JSON")
        rows = doc.get("components")
    else:
        version = doc.get("spdxVersion")
        if not isinstance(version, str) or not version.startswith("SPDX-2."):
            raise ValueError("Expected SPDX 2.x JSON")
        rows = doc.get("packages")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 150:
        raise ValueError("Expected 1 to 150 top-level components")

    components: dict[str, Component] = {}
    skipped = 0
    duplicates = 0
    for raw in rows:
        if not isinstance(raw, dict):
            raise TypeError("Invalid component object")
        if data.format == "cyclonedx":
            purl = raw.get("purl")
            licenses = raw.get("licenses", [])
            first = licenses[0] if isinstance(licenses, list) and licenses else {}
            item = first.get("license") if isinstance(first, dict) else None
            license_value = item.get("id") if isinstance(item, dict) else None
        else:
            refs = raw.get("externalRefs", [])
            if not isinstance(refs, list):
                raise ValueError("Invalid externalRefs")
            purl = next(
                (
                    ref.get("referenceLocator")
                    for ref in refs
                    if isinstance(ref, dict) and ref.get("referenceType") == "purl"
                ),
                None,
            )
            license_value = raw.get("licenseConcluded")
        if not isinstance(purl, str):
            skipped += 1
            continue
        try:
            if license_value in ("NOASSERTION", "NONE"):
                license_value = None
            component = Component(purl=purl, license=_license(license_value))
        except ValidationError:
            skipped += 1
            continue
        if component.purl in components:
            duplicates += 1
            previous = components[component.purl]
            if previous.license != component.license:
                components[component.purl] = Component(purl=component.purl)
        else:
            components[component.purl] = component
    if not components:
        raise ValueError("No supported explicit versioned package URLs")
    inventory = Inventory(
        target=data.target, source=data.source, components=list(components.values())
    )
    return inventory, {
        "format": data.format,
        "input_components": len(rows),
        "skipped_unsupported": skipped,
        "duplicate_identifiers": duplicates,
        "nested_components_imported": False,
    }
