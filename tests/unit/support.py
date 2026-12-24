"""What the tests share. Run them with: python3 -I -m unittest discover -s tests/unit"""
import importlib.util
import pathlib
import shutil
import sys
import tempfile
import unittest

# Or __pycache__ folders end up in the app directory.
sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NEW_DIGEST = 'sha256:' + 'a' * 64


class RepoCopy(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        for name in ('atvloadly', 'scripts', 'blueprints'):
            shutil.copytree(ROOT / name, self.tmp / name)
        for name in ('README.md', 'repository.yaml'):
            shutil.copy2(ROOT / name, self.tmp / name)

    def text(self, rel):
        return (self.tmp / rel).read_text(encoding='utf-8')


def trivy_vuln(vid, pkg, installed, severity, layer, fixed=''):
    return {'VulnerabilityID': vid, 'PkgID': f'{pkg}@{installed}', 'PkgName': pkg, 'InstalledVersion': installed,
            'FixedVersion': fixed, 'Status': 'fixed' if fixed else 'affected', 'Severity': severity,
            'Layer': {'Digest': 'sha256:d' + layer[-4:], 'DiffID': layer} if layer else {}}


TRIVY_REPORT = {
    'SchemaVersion': 2, 'Trivy': {'Version': '0.77.0'}, 'CreatedAt': '2026-12-17T10:00:00.123Z',
    'ArtifactName': 'atv-ci:amd64', 'ArtifactType': 'container_image',
    'Metadata': {'DiffIDs': ['sha256:base1', 'sha256:base2', 'sha256:app1'], 'ImageConfig': {'architecture': 'amd64'}},
    'Results': [
        {'Target': 'atv-ci:amd64 (debian 12.11)', 'Class': 'os-pkgs', 'Type': 'debian', 'Vulnerabilities': [
            trivy_vuln('CVE-0000-0001', 'libssl3', '3.0.15-1', 'HIGH', 'sha256:base1', '3.0.16-1'),
            trivy_vuln('CVE-0000-0002', 'nginx', '1.22.1-9', 'MEDIUM', 'sha256:app1'),
            trivy_vuln('CVE-0000-0003', 'curl', '7.88.1-10', 'CRITICAL', 'sha256:app1', '7.88.1-10+deb12u9'),
            trivy_vuln('CVE-0000-0001', 'libssl3', '3.0.15-1', 'HIGH', 'sha256:base1', '3.0.16-1'),
            trivy_vuln('CVE-0000-0004', 'zlib1g', '1:1.2.13', 'LOW', 'sha256:base2'),
        ]},
        {'Target': 'usr/bin/atvloadly', 'Class': 'lang-pkgs', 'Type': 'gobinary', 'Vulnerabilities': [
            trivy_vuln('GHSA-test-test-test', 'golang.org/x/net', 'v0.30.0', 'MEDIUM', 'sha256:base2', '0.33.0'),
        ]},
        {'Target': 'Python', 'Class': 'lang-pkgs', 'Type': 'python-pkg'},
    ],
}
