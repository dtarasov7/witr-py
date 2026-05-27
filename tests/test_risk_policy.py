#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402


def risky_result():
    sec = witr.SecurityContext(
        User="root",
        Uid=0,
        CapEff=["CAP_NET_RAW", "CAP_SYS_ADMIN"],
        CapPrm=["CAP_NET_RAW", "CAP_SYS_ADMIN"],
        NoNewPrivs="0",
        Seccomp="0",
        AppArmorLabel="unconfined",
    )
    cg = witr.CgroupContext(
        Runtime="docker",
        ContainerID="abcdef1234567890",
        SystemdUnit="docker-abcdef1234567890.scope",
        MemoryCurrent=90,
        MemoryMax=0,
        PidsCurrent=9,
        PidsMax=0,
        IOMax={},
    )
    proc = witr.Process(
        PID=1234,
        Command="nginx",
        Cmdline="nginx -g daemon off;",
        User="root",
        Container="docker: nginx",
    )
    return witr.Result(
        Process=proc,
        Ancestry=[proc],
        Source=witr.Source(Type=witr.SOURCE_SYSTEMD, Name="docker-abcdef1234567890.scope"),
        Warnings=["Process is running as root"],
        SecurityContext=sec,
        CgroupContext=cg,
    )


class RiskPolicyTests(unittest.TestCase):
    def test_assess_risk_records_baseline_identity_and_capability_reasons(self):
        result = risky_result()
        risk = witr.assess_risk(result)
        self.assertEqual(risk.Level, "high")
        self.assertGreaterEqual(risk.Score, 60)
        self.assertIn("Runs as root", risk.Reasons)
        self.assertTrue(any("CAP_SYS_ADMIN" in reason for reason in risk.Reasons))
        self.assertTrue(any("Seccomp is disabled" in reason for reason in risk.Reasons))

    def test_allowlist_suppresses_configured_categories_but_not_policy_findings(self):
        result = risky_result()
        policy = witr.RiskPolicy(
            Name="unit-policy",
            AllowedServices=["docker-*.scope"],
            DeniedContainers=["docker"],
            AllowlistedSuppressCategories=["identity", "baseline"],
            Requirements=[
                witr.RiskRequirement(
                    Name="container-controls",
                    Containers=["docker"],
                    RequireSeccomp=True,
                    RequireNoNewPrivs=True,
                    RequireMemoryLimit=True,
                    RequireIOLimit=True,
                    Score=11,
                )
            ],
        )
        risk = witr.assess_risk(result, policy)
        self.assertTrue(risk.PolicyAllowed)
        self.assertTrue(risk.PolicyDenied)
        self.assertTrue(any(item.startswith("service:docker-") for item in risk.PolicyMatches))
        self.assertTrue(any(item.startswith("container:docker") for item in risk.PolicyDenyMatches))
        self.assertIn("Runs as root", risk.SuppressedReasons)
        self.assertNotIn("Runs as root", risk.Reasons)
        self.assertTrue(any("Policy denylist matched" in reason for reason in risk.Reasons))
        self.assertTrue(any("seccomp must be enabled" in reason for reason in risk.Reasons))
        self.assertTrue(any("I/O limit must be configured" in reason for reason in risk.Reasons))

    def test_warning_allowlist_suppresses_matching_warning_reason(self):
        result = risky_result()
        result.Warnings = ["Cgroup memory pressure avg10 is elevated"]
        policy = witr.RiskPolicy(Name="warnings", AllowedWarnings=["*memory pressure*"])
        risk = witr.assess_risk(result, policy)
        self.assertIn("Cgroup memory pressure avg10 is elevated", risk.SuppressedReasons)
        self.assertNotIn("Cgroup memory pressure avg10 is elevated", risk.Reasons)

    def test_load_risk_policy_reads_thresholds_denylist_and_requirements(self):
        payload = {
            "name": "unit-json",
            "thresholds": {
                "risk_medium": 20,
                "risk_high": 50,
                "memory_usage_ratio": 95,
                "denylist_score": 33,
            },
            "allowlist": {
                "services": ["safe.service"],
                "suppress_categories": ["identity"],
            },
            "denylist": {
                "processes": ["nc", "ncat"],
            },
            "requirements": {
                "web-controls": {
                    "processes": ["nginx"],
                    "require": ["seccomp", "no_new_privs", "non_root"],
                    "score": 17,
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "policy.json")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(payload, fh)
            policy = witr.load_risk_policy(path)
        self.assertEqual(policy.Name, "unit-json")
        self.assertEqual(policy.MediumScore, 20)
        self.assertEqual(policy.HighScore, 50)
        self.assertEqual(policy.MemoryUsageRatio, 0.95)
        self.assertEqual(policy.DenylistScore, 33)
        self.assertEqual(policy.AllowedServices, ["safe.service"])
        self.assertEqual(policy.AllowlistedSuppressCategories, ["identity"])
        self.assertEqual(policy.DeniedProcesses, ["nc", "ncat"])
        self.assertEqual(len(policy.Requirements), 1)
        req = policy.Requirements[0]
        self.assertEqual(req.Name, "web-controls")
        self.assertTrue(req.RequireSeccomp)
        self.assertTrue(req.RequireNoNewPrivs)
        self.assertTrue(req.RequireNonRoot)
        self.assertEqual(req.Score, 17)


if __name__ == "__main__":
    unittest.main()
