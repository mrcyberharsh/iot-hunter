#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for SBOM Generator."""

import json
import tempfile
from pathlib import Path

import pytest

from modules.sbom import (
    SBOMGenerator,
    SBOMMetadata,
    SBOMComponent,
    ComponentType,
    SBOMFormat,
    create_sbom_from_scan,
    calculate_file_checksums,
)

pytestmark = pytest.mark.unit


class TestSBOMComponent:
    """Tests for SBOMComponent."""

    def test_component_creation(self):
        comp = SBOMComponent(
            name="test-lib",
            version="1.0.0",
            component_type=ComponentType.LIBRARY,
            license="MIT",
            supplier="Test Corp"
        )
        assert comp.name == "test-lib"
        assert comp.version == "1.0.0"
        assert comp.component_type.value == "library"
        assert comp.license == "MIT"
        assert comp.supplier == "Test Corp"
        assert comp.bom_ref is not None

    def test_component_with_checksums(self):
        comp = SBOMComponent(
            name="test-lib",
            version="1.0.0",
            checksums={"sha256": "abc123", "sha1": "def456"}
        )
        assert comp.checksums["sha256"] == "abc123"
        assert comp.checksums["sha1"] == "def456"


class TestSBOMGenerator:
    """Tests for SBOMGenerator."""

    def test_empty_generator(self):
        gen = SBOMGenerator()
        assert len(gen.components) == 0
        assert len(gen.relationships) == 0

    def test_add_component(self):
        gen = SBOMGenerator()
        comp = gen.add_component(
            SBOMComponent(name="lib-a", version="1.0")
        )
        assert len(gen.components) == 1
        assert gen.components[0].name == "lib-a"

    def test_add_relationship(self):
        gen = SBOMGenerator()
        gen.add_relationship("A", "B", "DEPENDS_ON")
        assert len(gen.relationships) == 1
        assert gen.relationships[0]["ref_a"] == "A"
        assert gen.relationships[0]["ref_b"] == "B"
        assert gen.relationships[0]["type"] == "DEPENDS_ON"

    def test_add_python_package(self):
        gen = SBOMGenerator()
        comp = gen.add_python_package(
            name="requests",
            version="2.31.0",
            license="Apache-2.0",
            supplier="PSF"
        )
        assert comp.name == "requests"
        assert comp.version == "2.31.0"
        assert comp.license == "Apache-2.0"
        assert comp.supplier == "PSF"
        assert comp.purl == "pkg:pypi/requests@2.31.0"

    def test_add_firmware_component(self):
        gen = SBOMGenerator()
        comp = gen.add_firmware_component(
            name="router-firmware",
            version="1.0.0",
            file_path="/path/to/firmware.bin",
            checksums={"sha256": "abc123"}
        )
        assert comp.name == "router-firmware"
        assert comp.component_type.value == "firmware"
        assert comp.checksums["sha256"] == "abc123"

    def test_generate_spdx(self):
        gen = SBOMGenerator()
        gen.add_component(
            SBOMComponent(name="lib-a", version="1.0", license="MIT")
        )
        gen.add_component(
            SBOMComponent(name="lib-b", version="2.0", license="Apache-2.0")
        )
        
        spdx = gen.generate_spdx()
        
        assert spdx["spdxVersion"] == "SPDX-2.3"
        assert spdx["name"] == "IoT Hunter SBOM"
        assert len(spdx["packages"]) == 2
        assert spdx["packages"][0]["name"] == "lib-a"
        assert spdx["packages"][1]["name"] == "lib-b"

    def test_generate_cyclonedx(self):
        gen = SBOMGenerator()
        gen.add_component(
            SBOMComponent(name="lib-a", version="1.0", license="MIT")
        )
        
        cdx = gen.generate_cyclonedx()
        
        assert cdx["bomFormat"] == "CycloneDX"
        assert cdx["specVersion"] == "1.6"
        assert len(cdx["components"]) == 1
        assert cdx["components"][0]["name"] == "lib-a"

    def test_to_json(self):
        gen = SBOMGenerator()
        gen.add_component(SBOMComponent(name="test", version="1.0"))
        
        spdx_json = gen.to_json(SBOMFormat.SPDX)
        cdx_json = gen.to_json(SBOMFormat.CYCLONEDX)
        
        spdx_data = json.loads(spdx_json)
        cdx_data = json.loads(cdx_json)
        
        assert spdx_data["spdxVersion"] == "SPDX-2.3"
        assert cdx_data["bomFormat"] == "CycloneDX"

    def test_add_python_package_method(self):
        gen = SBOMGenerator()
        comp = gen.add_python_package(
            name="requests",
            version="2.31.0",
            license="Apache-2.0",
            supplier="PSF"
        )
        assert comp.purl == "pkg:pypi/requests@2.31.0"
        assert comp.external_references is not None


class TestChecksums:
    """Tests for checksum calculation."""

    def test_calculate_checksums(self):
        with tempfile.NamedTemporaryFile(mode="wb", delete=False) as f:
            f.write(b"test content for checksum")
            temp_path = Path(f.name)
        
        try:
            checksums = calculate_file_checksums(temp_path, ["sha256", "sha1", "md5"])
            
            assert "sha256" in checksums
            assert "sha1" in checksums
            assert "md5" in checksums
            assert len(checksums["sha256"]) == 64
            assert len(checksums["sha1"]) == 40
            assert len(checksums["md5"]) == 32
        finally:
            temp_path.unlink()


class TestCreateSBOMFromScan:
    """Tests for create_sbom_from_scan function."""

    def test_create_from_scan_results(self):
        scan_results = {
            "devices": [
                {
                    "ip": "192.168.1.10",
                    "open_ports": [
                        {
                            "port": 80,
                            "protocol": "tcp",
                            "services": [
                                {"name": "httpd", "version": "2.4.41", "banner": "Apache"}
                            ]
                        }
                    ]
                }
            ],
            "discovery": {"interface": "eth0", "subnet": "192.168.1.0/24"},
            "python_dependencies": [
                {"name": "requests", "version": "2.31.0", "license": "Apache-2.0"}
            ]
        }
        
        generator = create_sbom_from_scan(scan_results)
        
        assert len(generator.components) >= 1
        # Check that service component was added
        service_comps = [c for c in generator.components if c.component_type.value == "application" and c.properties.get("port")]
        assert len(service_comps) == 1
        assert service_comps[0].properties["port"] == "80"


class TestSBOMFormatEnum:
    """Tests for SBOMFormat enum."""

    def test_enum_values(self):
        assert SBOMFormat.SPDX.value == "spdx"
        assert SBOMFormat.CYCLONEDX.value == "cyclonedx"


class TestComponentTypeEnum:
    """Tests for ComponentType enum."""

    def test_enum_values(self):
        assert ComponentType.APPLICATION.value == "application"
        assert ComponentType.LIBRARY.value == "library"
        assert ComponentType.FIRMWARE.value == "firmware"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])