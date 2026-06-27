#!/usr/bin/env python3
# test_policies.py - Corrected test cases

from pdp_server import XACMLPDP, Request, Decision

def test_policies():
    pdp = XACMLPDP("network_policies.xml")
    
    print("\n" + "="*80)
    print("XACML POLICY TEST RESULTS (Corrected)")
    print("="*80)
    print("Note: Policies block access TO specific ASes, not FROM")
    print("="*80)
    print(f"{'Source':<8} {'Target':<8} {'Action':<12} {'Expected':<12} {'Result':<12} {'Status':<8}")
    print("-"*80)
    
    test_cases = [
        # Permit cases
        ("150", "153", "ping", Decision.PERMIT, "✓ AS150 can ping AS153"),
        ("151", "153", "ping", Decision.PERMIT, "✓ AS151 can ping AS153"),
        ("150", "170", "ping", Decision.PERMIT, "✓ AS150 can ping AS170"),
        ("151", "153", "traceroute", Decision.PERMIT, "✓ AS151 can traceroute AS153"),
        ("160", "153", "ping", Decision.PERMIT, "✓ AS160 can ping AS153 (policy blocks TO AS160, not FROM)"),
        ("161", "170", "ping", Decision.PERMIT, "✓ AS161 can ping AS170"),
        
        # Deny cases
        ("150", "152", "ping", Decision.DENY, "✗ Cannot access AS152 (Policy 5)"),
        ("150", "160", "ssh", Decision.DENY, "✗ Cannot SSH to AS160 (Policy 6)"),
        ("150", "153", "ssh", Decision.DENY, "✗ Cannot SSH to AS153 (Policy 8)"),
        ("150", "170", "ssh", Decision.DENY, "✗ Cannot SSH to AS170 (Policy 9)"),
        ("150", "171", "http", Decision.DENY, "✗ AS150 cannot access AS171 (Policy 7)"),
        ("151", "170", "ssh", Decision.DENY, "✗ Cannot SSH to AS170 (Policy 9)"),
    ]
    
    passed = 0
    for src, dst, action, expected, desc in test_cases:
        req = Request(src, dst, action)
        decision = pdp.evaluate(req)
        status = "✓ PASS" if decision == expected else "✗ FAIL"
        if decision == expected:
            passed += 1
        print(f"AS{src:<4} AS{dst:<4} {action:<12} {expected.value:<12} {decision.value:<12} {status:<8}")
        print(f"  → {desc}")
    
    print("-"*80)
    print(f"\nSummary: {passed}/{len(test_cases)} tests passed")
    print("="*80)

if __name__ == "__main__":
    test_policies()
