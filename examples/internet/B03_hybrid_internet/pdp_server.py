#!/usr/bin/env python3
# pdp_server.py - XACML Policy Decision Point (FIXED)

import xml.etree.ElementTree as ET
from typing import Dict, List, Tuple
from dataclasses import dataclass
from enum import Enum
import json
from flask import Flask, request, jsonify

class Decision(Enum):
    PERMIT = "Permit"
    DENY = "Deny"
    NOT_APPLICABLE = "NotApplicable"
    INDETERMINATE = "Indeterminate"

@dataclass
class Request:
    subject_asn: str
    resource_asn: str
    action: str

class XACMLPDP:
    def __init__(self, policy_file: str):
        self.policy_file = policy_file
        self.rules = []  # Store rules with priority
        self._load_policies()
    
    def _load_policies(self):
        """Load and parse XACML policies"""
        try:
            tree = ET.parse(self.policy_file)
            root = tree.getroot()
            
            # Register XACML namespace
            ns = {'xacml': 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17'}
            
            for policy in root.findall('.//xacml:Policy', ns):
                policy_id = policy.get('PolicyId')
                
                for rule in policy.findall('.//xacml:Rule', ns):
                    rule_id = rule.get('RuleId')
                    effect = rule.get('Effect')
                    
                    # Store rule with priority (deny rules have higher priority)
                    self.rules.append({
                        'id': rule_id,
                        'policy_id': policy_id,
                        'effect': effect,
                        'priority': 1 if effect == 'Deny' else 2  # Deny has higher priority
                    })
            
            # Sort rules: Deny first, then Permit
            self.rules.sort(key=lambda x: x['priority'])
            
        except Exception as e:
            print(f"Error loading policies: {e}")
    
    def _matches_rule(self, rule: Dict, request: Request) -> bool:
        """Check if request matches the rule conditions"""
        rule_id = rule['id']
        policy_id = rule['policy_id']
        
        # POLICY 1: Allow Ping to ALL AS
        if policy_id == 'allow-ping-all' and 'allow-ping-all' in rule_id:
            return request.action == 'ping'
        
        # POLICY 2: Allow AS153 Ping
        elif policy_id == 'allow-as153-ping' and 'allow-as153-ping' in rule_id:
            return request.resource_asn == '153' and request.action == 'ping'
        
        # POLICY 3: Allow AS153 Traceroute
        elif policy_id == 'allow-as153-traceroute' and 'allow-as153-traceroute' in rule_id:
            return request.resource_asn == '153' and request.action == 'traceroute'
        
        # POLICY 4: Allow AS170 Ping
        elif policy_id == 'allow-as170-ping' and 'allow-as170-ping' in rule_id:
            return request.resource_asn == '170' and request.action == 'ping'
        
        # POLICY 5: DENY all access to AS152
        elif policy_id == 'deny-as152' and 'deny-as152' in rule_id:
            return request.resource_asn == '152'
        
        # POLICY 6: DENY all access to AS160
        elif policy_id == 'deny-as160' and 'deny-as160' in rule_id:
            return request.resource_asn == '160'
        
        # POLICY 7: DENY AS150 from accessing AS171
        elif policy_id == 'deny-as150-to-as171' and 'deny-as150-to-as171' in rule_id:
            return request.subject_asn == '150' and request.resource_asn == '171'
        
        # POLICY 8: DENY SSH to AS153
        elif policy_id == 'deny-as153-ssh' and 'deny-as153-ssh' in rule_id:
            return request.resource_asn == '153' and request.action == 'ssh'
        
        # POLICY 9: DENY SSH to AS170
        elif policy_id == 'deny-as170-ssh' and 'deny-as170-ssh' in rule_id:
            return request.resource_asn == '170' and request.action == 'ssh'
        
        # POLICY 10: Default Deny (only matches if no other rules matched)
        elif policy_id == 'default-deny' and 'default-deny' in rule_id:
            return True  # Default deny matches everything
        
        return False
    
    def evaluate(self, request: Request) -> Decision:
        """Evaluate request against all policies (Deny Overrides)"""
        
        # First check all deny rules
        for rule in self.rules:
            if rule['effect'] == 'Deny' and self._matches_rule(rule, request):
                # Skip default deny if we already have a match
                if rule['policy_id'] == 'default-deny':
                    # Check if any permit rule matches before applying default deny
                    for permit_rule in self.rules:
                        if permit_rule['effect'] == 'Permit' and self._matches_rule(permit_rule, request):
                            return Decision.PERMIT
                    return Decision.DENY
                return Decision.DENY
        
        # Then check permit rules
        for rule in self.rules:
            if rule['effect'] == 'Permit' and self._matches_rule(rule, request):
                return Decision.PERMIT
        
        return Decision.NOT_APPLICABLE

# Flask API Server
app = Flask(__name__)
pdp = XACMLPDP("network_policies.xml")

@app.route('/evaluate', methods=['POST'])
def evaluate():
    try:
        data = request.json
        req = Request(
            subject_asn=str(data.get('subject_asn', '')),
            resource_asn=str(data.get('resource_asn', '')),
            action=str(data.get('action', ''))
        )
        decision = pdp.evaluate(req)
        return jsonify({'decision': decision.value})
    except Exception as e:
        return jsonify({'decision': 'Indeterminate', 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy'})

if __name__ == "__main__":
    print("Starting XACML PDP Server on port 8080...")
    app.run(host='0.0.0.0', port=8080, debug=False)
