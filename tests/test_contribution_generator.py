"""Regression tests for the contribution-package generator.

The generator is exercised in temporary workspace roots with copied templates
and an empty repository-clone directory. Nothing is cloned and the real
workspace is never written.
"""

from __future__ import annotations

import json
import shutil
import unittest
from pathlib import Path

from tests import WORKSPACE_ROOT, run_script, temporary_directory

TEMPLATES = WORKSPACE_ROOT / "templates"
EXPECTED_FILES = {
    "ISSUE_BRIEF.md",
    "REPOSITORY_CONTEXT.md",
    "IMPLEMENTATION_SPEC.md",
    "TEST_EVIDENCE.md",
    "REVIEW_FINDINGS.md",
    "BROWSER_HANDOFF.md",
    "PR_DESCRIPTION.md",
    "task-manifest.json",
}


class GeneratorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("contribution-generator-")
        self.root = Path(self._tmp.name)
        shutil.copytree(TEMPLATES, self.root / "templates")
        (self.root / "repositories" / "psf__requests").mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def generate(self, *args: str, root: Path | None = None):
        return run_script(
            "new-contribution.sh",
            *args,
            env={"HARNESS_ROOT": str(root or self.root)},
        )

    def contribution(self, issue: str = "1234", slug: str = "timeout-retry") -> Path:
        return (
            self.root
            / "contributions"
            / "active"
            / "psf__requests"
            / f"{issue}-{slug}"
        )

    def manifest(self, issue: str = "1234", slug: str = "timeout-retry") -> dict:
        return json.loads(
            (self.contribution(issue, slug) / "task-manifest.json").read_text(
                encoding="utf-8"
            )
        )


class TestArgumentForms(GeneratorTestCase):
    def test_owner_repository_form(self) -> None:
        result = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "Created contributions/active/psf__requests/1234-timeout-retry",
            result.stdout,
        )
        directory = self.contribution()
        self.assertTrue(directory.is_dir())
        self.assertEqual(
            {path.name for path in directory.iterdir() if path.is_file()},
            EXPECTED_FILES,
        )
        self.assertTrue((directory / "artifacts").is_dir())
        self.assertTrue((directory / "runs").is_dir())

    def test_issue_url_form(self) -> None:
        result = self.generate(
            "https://github.com/psf/requests/issues/1234", "timeout-retry"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = self.manifest()
        self.assertEqual(manifest["task_id"], "psf__requests-1234-timeout-retry")
        self.assertEqual(manifest["repository"]["name"], "psf/requests")
        self.assertEqual(manifest["issue"]["number"], "1234")
        self.assertEqual(
            manifest["issue"]["url"], "https://github.com/psf/requests/issues/1234"
        )
        self.assertEqual(
            manifest["repository"]["url"], "https://github.com/psf/requests"
        )

    def test_issue_url_with_trailing_slash(self) -> None:
        result = self.generate(
            "https://github.com/psf/requests/issues/1234/", "timeout-retry"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_non_github_host_url_is_preserved(self) -> None:
        url = "https://gitlab.example.com/psf/requests/issues/1234"
        result = self.generate(url, "timeout-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = self.manifest()
        self.assertEqual(
            manifest["repository"]["url"], "https://gitlab.example.com/psf/requests"
        )
        self.assertEqual(manifest["issue"]["url"], url)


class TestPlaceholdersAndManifest(GeneratorTestCase):
    def test_placeholders_are_substituted_everywhere(self) -> None:
        result = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in self.contribution().rglob("*"):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("{{", text, path)

    def test_manifest_values_are_consistent(self) -> None:
        result = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = self.manifest()
        self.assertEqual(manifest["schema_version"], "1.0.0")
        self.assertEqual(manifest["task_id"], "psf__requests-1234-timeout-retry")
        self.assertRegex(manifest["harness_version"], r"^[0-9]+(\.[0-9]+)+$")
        self.assertEqual(
            manifest["repository"]["path"], "repositories/psf__requests"
        )
        self.assertEqual(
            manifest["contribution"]["directory"],
            "contributions/active/psf__requests/1234-timeout-retry",
        )
        self.assertEqual(
            manifest["contribution"]["worktree"],
            "worktrees/psf__requests/1234-timeout-retry",
        )
        self.assertEqual(
            manifest["contribution"]["branch"], "oss/1234-timeout-retry"
        )

    def test_browser_handoff_is_present_and_in_manifest(self) -> None:
        result = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        handoff = self.contribution() / "BROWSER_HANDOFF.md"
        self.assertTrue(handoff.is_file())
        self.assertIn("psf__requests-1234-timeout-retry", handoff.read_text(encoding="utf-8"))
        manifest = self.manifest()
        self.assertEqual(
            manifest["artifacts"]["browser_handoff"], "BROWSER_HANDOFF.md"
        )

    def test_paths_with_spaces_are_supported(self) -> None:
        spaced_tmp = temporary_directory("harness test space-")
        try:
            root = Path(spaced_tmp.name)
            shutil.copytree(TEMPLATES, root / "templates")
            (root / "repositories" / "psf__requests").mkdir(parents=True)
            result = self.generate(
                "psf/requests", "1234", "timeout-retry", root=root
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            directory = (
                root
                / "contributions"
                / "active"
                / "psf__requests"
                / "1234-timeout-retry"
            )
            self.assertTrue((directory / "BROWSER_HANDOFF.md").is_file())
        finally:
            spaced_tmp.cleanup()


class TestRejections(GeneratorTestCase):
    def test_invalid_repository_paths_are_rejected(self) -> None:
        for value in (
            "../evil",
            "owner/repo/extra",
            "owner",
            "owner/",
            "/owner/repo",
            "./repo",
            "owner/..",
            "../..",
        ):
            with self.subTest(value=value):
                result = self.generate(value, "1234", "timeout-retry")
                self.assertEqual(result.returncode, 2)
                self.assertIn("owner/repo", result.stderr)

    def test_dot_components_in_issue_url_are_rejected(self) -> None:
        result = self.generate(
            "https://github.com/../evil/issues/1234", "timeout-retry"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("owner/repo", result.stderr)

    def test_non_numeric_issue_is_rejected(self) -> None:
        result = self.generate("psf/requests", "abc", "timeout-retry")
        self.assertEqual(result.returncode, 2)
        self.assertIn("issue number must be numeric", result.stderr)

    def test_invalid_slug_is_rejected(self) -> None:
        for slug in ("UPPER", "has space", "-leading", "trailing-", "double--dash"):
            with self.subTest(slug=slug):
                result = self.generate("psf/requests", "1234", slug)
                self.assertEqual(result.returncode, 2)
                self.assertIn("lowercase kebab-case", result.stderr)

    def test_non_issue_url_is_rejected(self) -> None:
        for url in (
            "https://github.com/psf/requests/pull/1234",
            "https://github.com/psf/requests/issues/not-a-number",
            "not-a-url",
        ):
            with self.subTest(url=url):
                result = self.generate(url, "timeout-retry")
                self.assertEqual(result.returncode, 2)
                self.assertIn("expected owner/repo or an issue URL", result.stderr)

    def test_missing_repository_clone_is_rejected(self) -> None:
        result = self.generate("other/repo", "1234", "timeout-retry")
        self.assertEqual(result.returncode, 1)
        self.assertIn("repository clone not found", result.stderr)

    def test_existing_contribution_directory_is_rejected(self) -> None:
        first = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.generate("psf/requests", "1234", "timeout-retry")
        self.assertEqual(second.returncode, 1)
        self.assertIn("contribution directory already exists", second.stderr)

    def test_wrong_argument_count_is_rejected(self) -> None:
        for args in ((), ("psf/requests",), ("psf/requests", "1234", "slug", "extra")):
            with self.subTest(args=args):
                result = self.generate(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("usage:", result.stderr)

    def test_unsafe_hosts_and_delimiters_in_issue_url_are_rejected(self) -> None:
        for url in (
            "https://git|evil.example.com/psf/requests/issues/1234",
            "https://git&evil.example.com/psf/requests/issues/1234",
            "https://git\\evil.example.com/psf/requests/issues/1234",
            "https://..evil.example.com/psf/requests/issues/1234",
            "https://-evil.example.com/psf/requests/issues/1234",
        ):
            with self.subTest(url=url):
                result = self.generate(url, "timeout-retry")
                self.assertEqual(result.returncode, 2)

    def test_invalid_harness_version_and_untrusted_env_overrides(self) -> None:
        bad_ver = run_script(
            "new-contribution.sh",
            "psf/requests",
            "1234",
            "timeout-retry",
            env={
                "HARNESS_ROOT": str(self.root),
                "HARNESS_VERSION": "0.1.1|s|a|b|",
            },
        )
        self.assertEqual(bad_ver.returncode, 2)
        self.assertIn("HARNESS_VERSION", bad_ver.stderr)

        # Untrusted ISSUE_URL / REPOSITORY_URL in environment must not inject
        # sed delimiters or override the canonical derived URLs in 3-arg form.
        safe_res = run_script(
            "new-contribution.sh",
            "psf/requests",
            "1234",
            "timeout-retry",
            env={
                "HARNESS_ROOT": str(self.root),
                "ISSUE_URL": "https://evil.test/a|b&c\\d",
                "REPOSITORY_URL": "https://evil.test/repo|x&y",
            },
        )
        self.assertEqual(safe_res.returncode, 0, safe_res.stderr)
        manifest = self.manifest()
        self.assertEqual(
            manifest["issue"]["url"],
            "https://github.com/psf/requests/issues/1234",
        )
        self.assertEqual(
            manifest["repository"]["url"],
            "https://github.com/psf/requests",
        )


if __name__ == "__main__":
    unittest.main()
