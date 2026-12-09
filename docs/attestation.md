# Artifact evidence validation

Digest binding, validity window and fail-closed verifier adapter. Run `python -m unittest discover -v`. The verifier is injected and mocked in tests; no cryptographic signature verification, trust-root management or Sigstore integration is implemented. A production verifier must authenticate the complete canonical payload and signer identity.
