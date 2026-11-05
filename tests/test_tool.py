import unittest

from tool import analyze


class AuthorityTests(unittest.TestCase):
    def test_delegation_must_be_subset_of_both_principal_and_tool(self):
        report = analyze({
            "principals": {"agent": {"scopes": ["ticket:read"]}, "searcher": {"scopes": ["ticket:read"]}},
            "tools": {"search": {"identity": "searcher", "scopes": ["ticket:read"]}},
            "calls": [{"id": "c1", "caller": "agent", "tool": "search", "delegated_scopes": ["ticket:write"]}],
        })
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("delegation_exceeds_caller", codes)
        self.assertIn("tool_cannot_supply_scope", codes)
        self.assertFalse(report["safe_to_execute"])

    def test_valid_read_delegation_has_no_findings(self):
        report = analyze({
            "principals": {"agent": {"scopes": ["ticket:read"]}, "searcher": {"scopes": ["ticket:read"]}},
            "tools": {"search": {"identity": "searcher", "scopes": ["ticket:read"]}},
            "calls": [{"caller": "agent", "tool": "search", "delegated_scopes": ["ticket:read"]}],
        })
        self.assertEqual([], report["findings"])

    def test_wildcard_scope_is_reported(self):
        report = analyze({
            "principals": {"agent": {"scopes": ["*"]}},
            "tools": {},
            "calls": [],
        })
        self.assertEqual("unbounded_principal", report["findings"][0]["code"])


if __name__ == "__main__":
    unittest.main()
