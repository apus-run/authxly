import unittest
from pathlib import Path

import dependencies as policy


class Dependencies(unittest.TestCase):
    def test_adapters_must_pin_the_same_core(self):
        pins = {policy.CORE: "v0.10.0", policy.CORE + "/storage/db": "v0.9.0"}
        with self.assertRaises(ValueError):
            policy.validate_pins(pins)

    def test_unpublished_or_disguised_replacement(self):
        replacement = {"Old": {"Path": policy.CORE}, "New": {"Path": "../.."}}
        with self.assertRaises(ValueError):
            policy.validate_replacements(Path("contrib/fosite"), [replacement])
        policy.validate_replacements(Path("internal/providercheck"), [replacement])
        replacement["Old"]["Path"] = "other.org/module"
        with self.assertRaises(ValueError):
            policy.validate_replacements(Path("internal/providercheck"), [replacement])

    def test_fosite_has_no_retraction_exception(self):
        deps = {(policy.CACHE, "v1.0.0"): {"contrib/fosite"}}
        with self.assertRaisesRegex(ValueError, "retracted"):
            policy.audit_retractions(deps, [{"Path": policy.CACHE, "Version": "v1.0.0",
                                             "Retracted": ["withdrawn"]}])

    def test_offline_check_rejects_both_withdrawn_versions(self):
        for version in ("v1.0.0", "v1.0.1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                policy.validate_version("contrib/fosite", policy.CACHE, version)

    def test_version_match_in_another_module_is_allowed(self):
        policy.validate_version("examples", "example.org/lib", "v1.0.0")
        policy.validate_version("examples", policy.CACHE + "/v2", "v2.0.0")

    def test_retraction_lookup_must_be_complete(self):
        deps = {("example.org/a", "v1.0.0"): {"storage/db"}}
        with self.assertRaises(ValueError):
            policy.audit_retractions(deps, [])
        with self.assertRaises(ValueError):
            policy.audit_retractions(deps, [{"Path": "example.org/a", "Version": "v1.0.0",
                                             "Retracted": ["withdrawn"]}])


if __name__ == "__main__":
    unittest.main()
