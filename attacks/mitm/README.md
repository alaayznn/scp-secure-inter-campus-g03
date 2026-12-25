# Peer trust

T1 builds two independent trust hierarchies. A chain from the second fails under the first trust anchor. T5 checks the genuine portal from the branch, first with no trusted issuer and then with the group root and both CRLs. The client requires a matching name throughout. Disabling verification would remove the binding between the name and the trusted issuer. T5 remains partial because no DNS substitution or impersonation was performed.
