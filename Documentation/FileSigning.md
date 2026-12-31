# Signing and Verifying Files

Pass an absolute path, a PEM private key and its matching PEM certificate to `fg_SignFiles`.
Keep the returned functor alive while awaiting it. In manifest mode, the classical signature covers
the length-prefixed file contents in manifest order and the length-prefixed manifest. Save the
returned `CEJsonSorted` outside the signed directory. Adding a file changes the set of entries
that `fg_VerifyFiles` checks.

**The signing and verification defaults differ.** Without additional options, `fg_SignFiles` makes
a classical manifest signature without a timestamp. By default, `fg_VerifyFiles` requires both a
timestamp and a post-quantum signature. To meet these requirements, supply timestamp
servers, a post-quantum signer and the trusted roots for each chain.

```cpp
auto fSign = fg_SignFiles
	(
		fg_TempCopy(Path)
		, fg_Move(PrivateKey)
		, fg_Move(Certificate)
		, EDigestType_SHA512
		, fg_Move(TimestampOptions)
		, ESignatureFormat::mc_Manifest
		, fg_Move(PostQuantumSigner)
	)
;
auto Signature = co_await fSign();

CVerifyOptions Options;
Options.m_PostQuantumTrustedCACertificates = fg_Move(PostQuantumRoots);
auto fVerify = fg_VerifyFiles(fg_Move(Path), fg_Move(Signature), fg_Move(TrustedCAs), fg_Move(Options));
co_await fVerify();
```

## Certificates and verification options

- Pass the trusted classical certificates as the third argument to `fg_VerifyFiles`. A nonempty
  `m_AllowedKeyTypes` restricts the signer and every issuer in the classical chain. RSA sizes are
  minimums and elliptic curves must match exactly.
- For the post-quantum file signature, supply an ML-DSA-87 private key and certificate in PEM
  format in `CPostQuantumSigner`. A nonempty certificate enables the second signature.
  To verify it, supply the SLH-DSA-SHAKE-256f root that issued the certificate directly in
  `m_PostQuantumTrustedCACertificates`. A root generated with `CCertificateSignOptions::m_bUnsigned`
  omits its self-signature.
- The post-quantum signing certificate must include both `keyUsage` for digital signatures and
  `extendedKeyUsage` for code signing. Set `EVerifyFlag::mc_RequireKeyUsage` to require both extensions
  on the classical signing certificate too. Restrictions in present extensions always apply.
- To accept a classical manifest signature without a timestamp, set `m_Flags` to
  `EVerifyFlag::mc_None`. A supplied timestamp must still verify. When `mc_RequirePostQuantum` is
  clear, the verifier checks a present post-quantum signature only if you supply post-quantum roots.

For signatures that share a signing certificate, `fg_ExtractPostQuantumCertificate` returns the
certificate bytes and replaces `PostQuantum.Certificate` with `PostQuantum.CertificateDigest` in
the supplied object. Pass those same bytes in `CVerifyOptions::m_PostQuantumCertificates` for
verification. The lookup uses SHA-512 over the exact certificate bytes, including PEM whitespace.

## Timestamps and signature formats

Signing tries the URLs in `CTimestampOptions::m_TimestampURLs` in order. It accepts a verified RFC 3161
token for the classical signature bytes only if its time is within ten minutes of the signing host's
clock and within the validity period of each signing certificate. If the list is nonempty and no
token qualifies, signing fails. An empty list omits the timestamp in manifest mode.

Verification checks the signing certificates at the verified timestamp, or at the current time
when no token is present. Both operations use the system trust store for timestamps unless
`m_TimestampTrustedCACertificates` is nonempty.

`ESignatureFormat::mc_Detached` requires one regular file, SHA-512 and a timestamp server. The
classical signature covers the file bytes alone. The result contains `DigestAlgorithm`, `Certificate`,
`Signature`, `TimestampToken` and, when enabled, `PostQuantum`. Use `fg_VerifyFiles` only for manifests.

Pass the file bytes and a `CDetachedSignature` to `fg_VerifyDetachedSignature` with the trusted
classical roots and `CVerifyOptions`. It throws on failure. The certificate and post-quantum
checks follow the same options as `fg_VerifyFiles`. Supply the post-quantum certificate in
`CDetachedSignature` itself. The verifier ignores `m_PostQuantumCertificates` and requires a
timestamp over the SHA-512 digest of the classical signature even with `mc_RequireTimestamp` clear.

In either format, ML-DSA-87 signs a versioned message containing the format and SHA-512 digests of
the classical signed content, certificate, signature and timestamp token. The message uses `none`
in place of the token digest when there is no timestamp.
