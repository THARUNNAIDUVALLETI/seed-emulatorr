#!/usr/bin/env python3
from seedemu import *

def create_xacml_enforced_network():
    emu = Emulator()
    base = Base()
    routing = Routing()
    ebgp = Ebgp()
    ibgp = Ibgp()
    ospf = Ospf()

    # Create IXPs
    ix100 = base.createInternetExchange(100)
    ix101 = base.createInternetExchange(101)
    ix102 = base.createInternetExchange(102)

    ix100.getPeeringLan().setDisplayName('Advanced-Practice-100')
    ix101.getPeeringLan().setDisplayName('Advanced-Practice-101')
    ix102.getPeeringLan().setDisplayName('Advanced-Practice-102')

    # Transit ASes
    Makers.makeTransitAs(base, 2, [100, 101, 102], [(100, 101), (101, 102), (100, 102)])
    Makers.makeTransitAs(base, 3, [100, 101, 102], [(100, 101), (101, 102), (100, 102)])

    # Stub ASes
    as_list = []
    stub_ases = [
        (150,100), (151,100), (152,100), (153,100),
        (160,101), (161,101), (162,101), (163,101), (164,101),
        (170,102), (171,102), (172,102), (173,102), (174,102), (175,102)
    ]
    for asn, ix in stub_ases:
        as_obj = Makers.makeStubAsWithHosts(emu, base, asn, ix, 1)
        if as_obj is not None:
            as_list.append(as_obj)

    # Real-world router
    as99999 = base.createAutonomousSystem(99999)
    as99999.createRealWorldRouter('rw-real-world', prefixes=['0.0.0.0/1', '128.0.0.0/1']).joinNetwork('ix100', '10.100.0.99')

    # BGP peering
    ebgp.addRsPeers(100, [2,3])
    ebgp.addRsPeers(101, [2,3])
    ebgp.addRsPeers(102, [2,3])
    ebgp.addPrivatePeerings(100, [2], [150,151], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(100, [3], [152,153,99999], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(101, [2], [160,161,162], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(101, [3], [163,164], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(102, [2], [170,171,172], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(102, [3], [173,174,175], PeerRelationship.Provider)

    # XACML policy script that will be added to each node
    policy_script = '''#!/bin/bash
# Install iptables if missing (build-time installation is better, but this ensures it)
if ! command -v iptables &> /dev/null; then
    apt-get update && apt-get install -y iptables
fi

# Wait a moment for network interfaces
sleep 2

# Get AS number from hostname (e.g., as150h-host -> 150)
AS_NUM=$(echo $(hostname) | grep -oP '\\d+' | head -1)

# Apply XACML rules
iptables -A OUTPUT -d 10.152.0.0/16 -j DROP
iptables -A OUTPUT -d 10.160.0.0/16 -j DROP
[ "$AS_NUM" = "150" ] && iptables -A OUTPUT -d 10.171.0.0/16 -j DROP
iptables -A OUTPUT -d 10.153.0.0/16 -p tcp --dport 22 -j DROP
iptables -A OUTPUT -d 10.170.0.0/16 -p tcp --dport 22 -j DROP

echo "XACML policies applied on $(hostname)"
'''

    # Apply to every router and host
    for as_obj in as_list:
        # Router
        router = as_obj.getRouter()
        if router:
            router.addFile('/usr/local/bin/xacml.sh', policy_script)
            router.addBuildCommand('chmod +x /usr/local/bin/xacml.sh')
            router.addStartCommand('/usr/local/bin/xacml.sh')
        # Hosts
        for host in as_obj.getHosts():
            host.addFile('/usr/local/bin/xacml.sh', policy_script)
            host.addBuildCommand('chmod +x /usr/local/bin/xacml.sh')
            host.addStartCommand('/usr/local/bin/xacml.sh')

    # Add layers
    emu.addLayer(base)
    emu.addLayer(routing)
    emu.addLayer(ebgp)
    emu.addLayer(ibgp)
    emu.addLayer(ospf)

    # Render and compile
    emu.render()
    emu.compile(Docker(), './output', override=True)

    print("=" * 70)
    print("SUCCESS: XACML-enforced network created.")
    print("To start: cd output && docker-compose up -d")
    print("To test: docker exec <container> ping 10.152.0.71   (should fail)")
    print("=" * 70)

if __name__ == "__main__":
    create_xacml_enforced_network()
