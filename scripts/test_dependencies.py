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

    def test_exception_is_specific_to_the_engine_and_version(self):
        uses = {"contrib/fosite": "v0.49.0"}
        self.assertTrue(policy.known_retraction(policy.CACHE, "v1.0.0", uses))
        self.assertFalse(policy.known_retraction(policy.CACHE, "v1.0.1", uses))
        self.assertFalse(policy.known_retraction(policy.CACHE, "v1.0.0", {"contrib/fosite": "v0.50.0"}))
        self.assertFalse(policy.known_retraction(policy.CACHE, "v1.0.0", {"storage/db": "v0.49.0"}))

    def test_retraction_exception_does_not_cover_direct_import(self):
        with self.assertRaises(ValueError):
            policy.validate_requirement("contrib/fosite", {"Path": policy.CACHE, "Version": "v1.0.0"})

    def test_missing_upstream_notice_is_not_a_pass(self):
        deps = {(policy.CACHE, "v1.0.0"): {"contrib/fosite": "v0.49.0"}}
        with self.assertRaises(ValueError):
            policy.audit_retractions(deps, [{"Path": policy.CACHE, "Version": "v1.0.0"}])

    def test_retraction_lookup_must_be_complete(self):
        deps = {("example.org/a", "v1.0.0"): {"storage/db": None}}
        with self.assertRaises(ValueError):
            policy.audit_retractions(deps, [])
        with self.assertRaises(ValueError):
            policy.audit_retractions(deps, [{"Path": "example.org/a", "Version": "v1.0.0",
                                             "Retracted": ["withdrawn"]}])


if __name__ == "__main__":
    unittest.main()
