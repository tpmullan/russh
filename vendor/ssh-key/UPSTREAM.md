# ssh-key composite signature backport

The base is RustCrypto `ssh-key` 0.7.0-rc.12 at `9a7a73b`. The
composite signature changes come from RustCrypto/SSH PR #583 at
`2e32cdc4bc56a4b55a4051b7d1afd0edca8545b9`.

The backport preserves the released `ssh-encoding` and `ssh-cipher`
dependencies. Its composite key decoder uses the 0.3 reader API with
fixed-size buffers for the public key and the zeroized private seed.
The source retains the upstream MIT and Apache-2.0 licenses.
