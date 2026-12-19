# Cryptographic migration boundaries

[Optional transport policy](../deploy/hybrid-tls.cnf) is a service-local OpenSSL profile. Test in staging with a compatible TLS terminator. Set OPENSSL_CONF only for that process. Verify that TLS 1.3 peers actually negotiate X25519MLKEM768, then test older peers separately. Classical X25519 and P-256 remain fallback groups. Confirm the library linked into each service and repeat the test across any reverse proxy. A configuration file alone cannot prove negotiation.

Keep an inventory of endpoint, library, negotiated group, certificate chain, artifact signer and renewal dates. Test rotation and removal of the policy before rollout. Release checksum attestations and existing manifest verification use separate trust paths. ML-DSA and SLH-DSA signing are deferred pending interoperable signing, verification and key recovery tests. No claim covers archived data or every peer.
