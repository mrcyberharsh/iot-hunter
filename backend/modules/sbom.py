#!/usr/bin/env python3
"""SBOM Generator for IoT Hunter.

Generates Software Bill of Materials in SPDX 2.3 and CycloneDX 1.6 formats.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from dataclasses import dataclass, field, asdict
from enum import Enum

# SPDX License identifiers (common subset)
SPDX_LICENSES = {
    "MIT", "Apache-2.0", "GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only",
    "LGPL-3.0-only", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0",
    "AGPL-3.0-only", "GPL-2.0-or-later", "GPL-3.0-or-later",
    "LGPL-2.1-or-later", "LGPL-3.0-or-later", "BSD-4-Clause",
    "Python-2.0", "Zlib", "OpenSSL", "Unlicense", "CC0-1.0"
}


class SBOMFormat(Enum):
    SPDX = "spdx"
    CYCLONEDX = "cyclonedx"


class ComponentType(Enum):
    APPLICATION = "application"
    LIBRARY = "library"
    FRAMEWORK = "framework"
    CONTAINER = "container"
    OPERATING_SYSTEM = "operating-system"
    DEVICE = "device"
    FIRMWARE = "firmware"
    FILE = "file"


@dataclass
class SBOMComponent:
    """Represents a software component in the SBOM."""
    name: str
    version: str
    component_type: ComponentType = ComponentType.LIBRARY
    supplier: Optional[str] = None
    description: Optional[str] = None
    license: Optional[str] = None
    copyright: Optional[str] = None
    cpe: Optional[str] = None
    purl: Optional[str] = None
    checksums: Dict[str, str] = field(default_factory=dict)
    external_references: List[Dict[str, str]] = field(default_factory=list)
    properties: Dict[str, str] = field(default_factory=dict)
    
    # CycloneDX specific
    bom_ref: Optional[str] = None
    group: Optional[str] = None
    author: Optional[str] = None
    publisher: Optional[str] = None
    hashes: List[Dict[str, str]] = field(default_factory=list)
    licenses: List[Dict[str, Any]] = field(default_factory=list)
    components: List['SBOMComponent'] = field(default_factory=list)
    
    def __post_init__(self):
        if self.bom_ref is None:
            self.bom_ref = f"{self.name}-{self.version}-{uuid.uuid4().hex[:8]}"
        if self.component_type == ComponentType.LIBRARY and self.group is None:
            self.group = self.name.split("-")[0] if "-" in self.name else self.name


@dataclass
class SBOMMetadata:
    """SBOM document metadata."""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tools: List[Dict[str, str]] = field(default_factory=list)
    authors: List[str] = field(default_factory=list)
    component: Optional[SBOMComponent] = None
    
    # SPDX specific
    spdx_version: str = "SPDX-2.3"
    data_license: str = "CC0-1.0"
    document_namespace: str = field(default_factory=lambda: f"https://iot-hunter.mrcyberpulse.com/sbom/{uuid.uuid4()}")
    document_name: str = "IoT Hunter SBOM"
    spdx_id: str = "SPDXRef-DOCUMENT"
    creator: str = "Tool: IoT Hunter"
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    
    # CycloneDX specific
    spec_version: str = "1.6"
    serial_number: str = field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")


class SBOMGenerator:
    """Generates SBOM in SPDX and CycloneDX formats."""
    
    def __init__(self, metadata: Optional[SBOMMetadata] = None):
        self.metadata = metadata or SBOMMetadata()
        self.components: List[SBOMComponent] = []
        self.relationships: List[Dict[str, Any]] = []
    
    def add_component(self, component: SBOMComponent) -> SBOMComponent:
        """Add a component to the SBOM."""
        self.components.append(component)
        return component
    
    def add_relationship(self, ref_a: str, ref_b: str, relationship_type: str) -> None:
        """Add a relationship between components."""
        self.relationships.append({
            "ref_a": ref_a,
            "ref_b": ref_b,
            "type": relationship_type
        })
    
    def add_python_package(self, name: str, version: str, license: Optional[str] = None,
                           description: Optional[str] = None, supplier: Optional[str] = None,
                           checksums: Optional[Dict[str, str]] = None) -> SBOMComponent:
        """Add a Python package component."""
        comp = SBOMComponent(
            name=name,
            version=version,
            component_type=ComponentType.LIBRARY,
            supplier=supplier,
            description=description,
            license=license,
            cpe=f"cpe:2.3:a:python:{name}:{version}:*:*:*:*:*:*:*",
            purl=f"pkg:pypi/{name}@{version}",
            checksums=checksums or {},
            external_references=[
                {"type": "website", "url": f"https://pypi.org/project/{name}/{version}/"},
                {"type": "distribution", "url": f"https://pypi.org/project/{name}/{version}/"}
            ]
        )
        self.add_component(comp)
        return comp
    
    def add_firmware_component(self, name: str, version: str, file_path: str,
                               license: Optional[str] = None, supplier: Optional[str] = None,
                               checksums: Optional[Dict[str, str]] = None) -> SBOMComponent:
        """Add a firmware component."""
        comp = SBOMComponent(
            name=name,
            version=version,
            component_type=ComponentType.FIRMWARE,
            supplier=supplier,
            description=f"Firmware component: {name}",
            license=license,
            purl=f"pkg:generic/{name}@{version}",
            checksums=checksums or {},
            external_references=[
                {"type": "file", "url": f"file://{file_path}"}
            ]
        )
        self.add_component(comp)
        return comp
    
    def add_service_component(self, name: str, version: str, port: int, protocol: str,
                              banner: Optional[str] = None) -> SBOMComponent:
        """Add a network service component."""
        comp = SBOMComponent(
            name=name,
            version=version,
            component_type=ComponentType.APPLICATION,
            description=f"Network service: {name} on port {port}/{protocol}",
            purl=f"pkg:generic/{name}@{version}",
            properties={
                "port": str(port),
                "protocol": protocol,
                "banner": banner or ""
            }
        )
        self.add_component(comp)
        return comp
    
    def generate_spdx(self) -> Dict[str, Any]:
        """Generate SPDX 2.3 format SBOM."""
        spdx = {
            "spdxVersion": self.metadata.spdx_version,
            "dataLicense": self.metadata.data_license,
            "SPDXID": self.metadata.spdx_id,
            "documentNamespace": self.metadata.document_namespace,
            "name": self.metadata.document_name,
            "documentDescribes": [self.metadata.component.bom_ref] if self.metadata.component else [],
            "creationInfo": {
                "created": self.metadata.created,
                "creators": [self.metadata.creator],
                "licenseListVersion": "3.20"
            },
            "packages": [],
            "relationships": []
        }
        
        # Add packages
        for comp in self.components:
            pkg = self._component_to_spdx_package(comp)
            spdx["packages"].append(pkg)
        
        # Add relationships
        for rel in self.relationships:
            spdx["relationships"].append({
                "spdxElementId": rel["ref_a"],
                "relationshipType": rel["type"].upper(),
                "relatedSpdxElement": rel["ref_b"]
            })
        
        # Add document describes relationship
        if self.metadata.component:
            spdx["relationships"].insert(0, {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": self.metadata.component.bom_ref
            })
        
        return spdx
    
    def _component_to_spdx_package(self, comp: SBOMComponent) -> Dict[str, Any]:
        """Convert component to SPDX package."""
        pkg = {
            "SPDXID": comp.bom_ref,
            "name": comp.name,
            "versionInfo": comp.version,
            "downloadLocation": comp.external_references[0].get("url", "NOASSERTION") if comp.external_references else "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": comp.license or "NOASSERTION",
            "licenseDeclared": comp.license or "NOASSERTION",
            "copyrightText": comp.copyright or "NOASSERTION",
        }
        
        # Add supplier
        if comp.supplier:
            pkg["supplier"] = f"Organization: {comp.supplier}"
        
        # Add description
        if comp.description:
            pkg["description"] = comp.description
        
        # Add checksums
        if comp.checksums:
            pkg["checksums"] = [
                {"algorithm": alg.upper(), "checksumValue": val}
                for alg, val in comp.checksums.items()
            ]
        
        # Add external references
        if comp.external_references:
            pkg["externalRefs"] = [
                {
                    "referenceCategory": ref.get("type", "OTHER"),
                    "referenceType": ref.get("type", "OTHER").upper(),
                    "referenceLocator": ref.get("url", "")
                }
                for ref in comp.external_references
            ]
        
        # Add CPE
        if comp.cpe:
            pkg["externalRefs"] = pkg.get("externalRefs", []) + [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "cpe23Type",
                "referenceLocator": comp.cpe
            }]
        
        return pkg
    
    def generate_cyclonedx(self) -> Dict[str, Any]:
        """Generate CycloneDX 1.6 format SBOM."""
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": self.metadata.spec_version,
            "serialNumber": self.metadata.serial_number,
            "version": 1,
            "metadata": {
                "timestamp": self.metadata.timestamp,
                "tools": self.metadata.tools,
                "authors": [{"name": a} for a in self.metadata.authors],
                "component": self._component_to_cyclonedx(self.metadata.component) if self.metadata.component else None
            },
            "components": [],
            "dependencies": [],
            "services": []
        }
        
        # Add components
        for comp in self.components:
            if comp.component_type in (ComponentType.LIBRARY, ComponentType.FRAMEWORK, ComponentType.APPLICATION):
                bom["components"].append(self._component_to_cyclonedx(comp))
            elif comp.component_type == ComponentType.FIRMWARE:
                bom["components"].append(self._component_to_cyclonedx(comp))
        
        # Add services
        for comp in self.components:
            if comp.component_type == ComponentType.APPLICATION and comp.properties.get("port"):
                bom["services"].append(self._service_to_cyclonedx(comp))
        
        # Add dependencies
        for rel in self.relationships:
            bom["dependencies"].append({
                "ref": rel["ref_a"],
                "dependsOn": [rel["ref_b"]]
            })
        
        return bom
    
    def _component_to_cyclonedx(self, comp: Optional[SBOMComponent]) -> Dict[str, Any]:
        """Convert component to CycloneDX format."""
        if not comp:
            return {}
        
        cx = {
            "bom-ref": comp.bom_ref,
            "type": comp.component_type.value,
            "name": comp.name,
            "version": comp.version,
        }
        
        if comp.group:
            cx["group"] = comp.group
        
        if comp.description:
            cx["description"] = comp.description
        
        if comp.supplier:
            cx["supplier"] = {"name": comp.supplier}
        
        if comp.author:
            cx["author"] = comp.author
        
        if comp.publisher:
            cx["publisher"] = comp.publisher
        
        # Licenses
        if comp.license:
            cx["licenses"] = [{"license": {"id": comp.license}}]
        
        # Copyright
        if comp.copyright:
            cx["copyright"] = comp.copyright
        
        # CPE
        if comp.cpe:
            cx["cpe"] = comp.cpe
        
        # PURL
        if comp.purl:
            cx["purl"] = comp.purl
        
        # Hashes
        if comp.checksums:
            cx["hashes"] = [
                {"alg": alg.upper(), "content": val}
                for alg, val in comp.checksums.items()
            ]
        
        # External references
        if comp.external_references:
            cx["externalReferences"] = [
                {
                    "type": ref.get("type", "website").upper(),
                    "url": ref.get("url", "")
                }
                for ref in comp.external_references
            ]
        
        # Properties
        if comp.properties:
            cx["properties"] = [
                {"name": k, "value": v} for k, v in comp.properties.items()
            ]
        
        # Sub-components
        if comp.components:
            cx["components"] = [self._component_to_cyclonedx(c) for c in comp.components]
        
        return cx
    
    def _service_to_cyclonedx(self, comp: SBOMComponent) -> Dict[str, Any]:
        """Convert service component to CycloneDX service."""
        return {
            "bom-ref": comp.bom_ref,
            "name": comp.name,
            "version": comp.version,
            "description": comp.description,
            "properties": [
                {"name": "port", "value": comp.properties.get("port", "")},
                {"name": "protocol", "value": comp.properties.get("protocol", "")},
                {"name": "banner", "value": comp.properties.get("banner", "")}
            ]
        }
    
    def to_json(self, format: SBOMFormat = SBOMFormat.SPDX) -> str:
        """Generate SBOM as JSON string."""
        if format == SBOMFormat.SPDX:
            return json.dumps(self.generate_spdx(), indent=2)
        else:
            return json.dumps(self.generate_cyclonedx(), indent=2)
    
    def to_dict(self, format: SBOMFormat = SBOMFormat.SPDX) -> Dict[str, Any]:
        """Generate SBOM as dictionary."""
        if format == SBOMFormat.SPDX:
            return self.generate_spdx()
        else:
            return self.generate_cyclonedx()


def calculate_file_checksums(file_path: Path, algorithms: List[str] = None) -> Dict[str, str]:
    """Calculate checksums for a file."""
    if algorithms is None:
        algorithms = ["sha256", "sha1", "md5"]
    
    hashes = {alg: hashlib.new(alg) for alg in algorithms}
    
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            for h in hashes.values():
                h.update(chunk)
    
    return {alg: h.hexdigest() for alg, h in hashes.items()}


def create_sbom_from_scan(scan_results: Dict[str, Any], 
                          firmware_path: Optional[str] = None) -> SBOMGenerator:
    """Create SBOM from IoT Hunter scan results."""
    generator = SBOMGenerator()
    
    # Add tool metadata
    generator.metadata.tools.append({
        "name": "IoT Hunter",
        "version": "1.0.0",
        "vendor": "MR Cyber Pulse"
    })
    
    # Add firmware component if provided
    if firmware_path:
        fp = Path(firmware_path)
        if fp.exists():
            checksums = calculate_file_checksums(fp)
            generator.add_firmware_component(
                name=fp.name,
                version="1.0",
                file_path=firmware_path,
                checksums=checksums
            )
    
    # Add discovered services
    for device in scan_results.get("devices", []):
        for port_info in device.get("open_ports", []):
            for service in port_info.get("services", []):
                generator.add_service_component(
                    name=service.get("name", "unknown"),
                    version=service.get("version", "unknown"),
                    port=port_info.get("port", 0),
                    protocol=port_info.get("protocol", "tcp"),
                    banner=service.get("banner", "")
                )
    
    # Add Python dependencies
    for dep in scan_results.get("python_dependencies", []):
        generator.add_python_package(
            name=dep.get("name", ""),
            version=dep.get("version", ""),
            license=dep.get("license"),
            description=dep.get("description"),
            supplier=dep.get("supplier")
        )
    
    # Add main component
    main_comp = SBOMComponent(
        name="IoT Hunter Scan Result",
        version="1.0",
        component_type=ComponentType.APPLICATION,
        description="IoT Hunter scan result SBOM",
        supplier="MR Cyber Pulse",
        license="AGPL-3.0-or-later"
    )
    generator.metadata.component = main_comp
    generator.add_component(main_comp)
    
    # Link components to main
    for comp in generator.components:
        if comp.bom_ref != main_comp.bom_ref:
            generator.add_relationship(main_comp.bom_ref, comp.bom_ref, "DESCRIBES")
    
    return generator


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Generate SBOM from IoT Hunter scan")
    parser.add_argument("--scan-results", help="Path to scan results JSON")
    parser.add_argument("--firmware", help="Path to firmware file")
    parser.add_argument("--format", choices=["spdx", "cyclonedx"], default="spdx")
    parser.add_argument("--output", help="Output file path")
    
    args = parser.parse_args()
    
    scan_results = {}
    if args.scan_results:
        with open(args.scan_results) as f:
            scan_results = json.load(f)
    
    generator = create_sbom_from_scan(scan_results, args.firmware)
    
    fmt = SBOMFormat.SPDX if args.format == "spdx" else SBOMFormat.CYCLONEDX
    output = generator.to_json(fmt)
    
    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"SBOM written to {args.output}")
    else:
        print(output)