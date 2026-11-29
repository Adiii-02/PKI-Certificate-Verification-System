# PKI Certificate Verification System

A local Public Key Infrastructure (PKI) web application built with Python and Flask for issuing X.509 certificates, validating certificate trust chains, revoking certificates through signed Certificate Revocation Lists (CRLs), and demonstrating common certificate trust failures.

The project performs real cryptographic operations using Python's `cryptography` library and independently cross-validates certificate decisions using OpenSSL.

---

## PKI Architecture

```text
                Root CA
             Trust Anchor
                  |
                  | signs
                  v
           Intermediate CA
                  |
                  | signs
                  v
        End-Entity Certificate
           /             \
      Server             User