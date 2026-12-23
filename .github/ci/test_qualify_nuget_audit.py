"""Source-bound adversarial tests for dynamically enumerated NuGet audit identities."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET


class NuGetAuditIdentityContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before_cwd = Path.cwd()
        cls.temp = tempfile.TemporaryDirectory(prefix="REV016_W1166_NUGET_AUDIT_")
        cls.home = Path(cls.temp.name)
        cls.root = cls.home / "NativeDotNet"
        cls.root.mkdir()
        cls.ci = cls.home / ".github" / "ci"
        cls.ci.mkdir(parents=True)
        candidate = Path(__file__).with_name("qualify.py")
        (cls.ci / "qualify.py").write_bytes(candidate.read_bytes())
        import shutil
        cls.solution_text = (Path(__file__).parents[3] / "Hardening.slnx").read_text(encoding="utf-8") if (Path(__file__).parents[3] / "Hardening.slnx").is_file() else None
        # A synthetic but exact sixteen-project solution is fixture-owned; no real project mutation.
        names = [
            *[f"src/Hardening.{n}/Hardening.{n}.csproj" for n in ("Application","Broker","Desktop","Domain","Persistence","Privileged","Recovery","Windows")],
            *[f"tests/Hardening.{n}/Hardening.{n}.csproj" for n in ("BenchmarkWorkloads","Benchmarks","Concurrency","Domain.Checks","Framework.Tests","Persistence.Checks","Qualification","Windows.Checks")],
        ]
        cls.paths = []
        for name in names:
            project = cls.root / name
            project.parent.mkdir(parents=True, exist_ok=True)
            project.write_text("<Project />", encoding="utf-8")
            cls.paths.append(project)
        cls.solution = cls.root / "Hardening.slnx"
        cls.solution_source = "<Solution><Folder Name='/src/'>" + "".join(
            f"<Project Path='{p.relative_to(cls.root).as_posix()}' />" for p in cls.paths
        ) + "</Folder></Solution>"
        cls.solution.write_text(cls.solution_source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("w1166_qualify_isolated", cls.ci / "qualify.py")
        cls.module = importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(cls.module)

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.before_cwd)
        cls.temp.cleanup()

    def base(self):
        return {"version":1,"projects":[{"path":str(p),"frameworks":[]} for p in self.paths]}

    def test_complete_sixteen_projects_admitted(self):
        self.module.validate_nuget_audit(self.base())

    def test_missing_source_project_denied(self):
        data=self.base()
        data["projects"].pop()
        with self.assertRaisesRegex(RuntimeError,"cover"):self.module.validate_nuget_audit(data)

    def test_duplicate_project_record_denied(self):
        data=self.base()
        data["projects"].append(data["projects"][0])
        with self.assertRaisesRegex(RuntimeError,"duplicate"):self.module.validate_nuget_audit(data)

    def test_foreign_project_denied(self):
        data=self.base()
        with tempfile.TemporaryDirectory() as td:
            project=Path(td)/"Injected.csproj"
            project.write_text("<Project />",encoding="utf-8")
            data["projects"][0]["path"]=str(project)
            with self.assertRaisesRegex(RuntimeError,"unknown"):self.module.validate_nuget_audit(data)

    def test_missing_report_version_denied(self):
        data=self.base()
        data["version"]=2
        with self.assertRaisesRegex(RuntimeError,"schema"):self.module.validate_nuget_audit(data)

    def test_reported_vulnerability_denied(self):
        data=self.base()
        data["projects"][0]["frameworks"]=[{"topLevelPackages":[{"id":"Unsafe","vulnerabilities":[{"severity":"high","advisoryurl":"https://example.invalid"}]}]}]
        with self.assertRaisesRegex(RuntimeError,"vulnerabilities"):self.module.validate_nuget_audit(data)

    def test_nonlisted_source_project_denied(self):
        extra=self.root/"tests"/"Unlisted"/"Unlisted.csproj"
        extra.parent.mkdir(parents=True)
        extra.write_text("<Project/>",encoding="utf-8")
        try:
            with self.assertRaisesRegex(RuntimeError,"project population"):self.module.validate_nuget_audit(self.base())
        finally:
            extra.unlink()

    def test_duplicate_project_in_solution_denied(self):
        extra=f"<Project Path='{self.paths[0].relative_to(self.root).as_posix()}' />"
        self.solution.write_text(self.solution_source.replace("</Solution>", extra+"</Solution>"),encoding="utf-8")
        try:
            with self.assertRaisesRegex(RuntimeError,"duplicate"):self.module.validate_nuget_audit(self.base())
        finally:
            self.solution.write_text(self.solution_source,encoding="utf-8")

    def test_solution_path_traversal_denied(self):
        extra="<Project Path='../../outside.csproj' />"
        self.solution.write_text(self.solution_source.replace("</Solution>", extra+"</Solution>"),encoding="utf-8")
        try:
            with self.assertRaisesRegex(RuntimeError,"escaped"):self.module.validate_nuget_audit(self.base())
        finally:
            self.solution.write_text(self.solution_source,encoding="utf-8")

    def test_malformed_package_data_denied(self):
        data=self.base()
        data["projects"][0]["frameworks"]=[{"topLevelPackages":{}}]
        with self.assertRaisesRegex(RuntimeError,"package collection"):self.module.validate_nuget_audit(data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
