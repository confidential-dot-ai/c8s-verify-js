# Security policy

## Report a vulnerability

Report it privately through GitHub: on this repository's **Security** tab, click **Report a vulnerability** ([new advisory](https://github.com/confidential-dot-ai/c8s-verify-js/security/advisories/new)). Do not open a public issue.

Include the library version or commit, the platform (`snp`, `az-snp`, `tdx`, `az-tdx`), the entry point you called, and the smallest input that shows the problem.

## What this library protects

The client verifies the hardware evidence of a C8s router or load balancer and binds a post-quantum key exchange to it. Traffic sealed in that channel ends inside the router's TEE: a network attacker, a TLS terminator or the host can relay or drop it, but cannot read or forge it. See [Trust boundary and defaults](README.md#trust-boundary-and-defaults) and the trust model in [PROTOCOL.md](PROTOCOL.md).

Reports we want include:

- A way to pass verification without genuine evidence for the identity you pinned.
- A way to read or forge sealed traffic, or replay it into another session.
- A pin or option the documentation says is enforced and that is not.
- Bytes from the network that hang the client, exhaust its memory, or fail with an error other than `C8sVerifyError` where the README promises one.

## Outside the threat model

- **What runs behind the router.** The library verifies the router's TEE only. Backend pods are vouched for by the cluster's attested mesh and by the route manifest the evidence binds, not by evidence the client checks itself. GPUs are attested by the node at boot, inside the measured node image; no GPU evidence reaches the client.
- **Model weights.** Nothing in the evidence identifies which weights a backend serves.
- **Per-response proof.** Responses are authenticated inside the session; the library produces no signature a third party can check.
- **Traffic metadata.** A TLS terminator sees request and frame sizes, timing and the session ID. Lengths are not hidden.
- **Hardware flaws and side channels** of the TEE itself. On SEV-SNP no TCB floor applies unless you set `minTcb`.
- **Your pins.** Measurements, `taImages`, `operatorKeys`, `meshCaPem` and allowlists are trusted as given. Obtain them over a channel you already trust.
- **Holders of a shared session.** Anyone who holds a session from `share()` can read and forge that session's traffic.
- **`attestLB()` over a transport that hides the server certificate**, such as browser or Workers `fetch()`. Use `connect()` for an attested channel.
- **Availability.** A party on the path can delay or drop answers. To bound how long a check waits, pass a `fetch` that sets an `AbortSignal`.
