// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>
#include <Mib/Concurrency/ActorFunctor>
#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Container/Vector>
#include <Mib/Encoding/EJson>
#include <Mib/Cryptography/Hash>
#include <Mib/Cryptography/PublicCrypto>

namespace NMib::NCryptography
{
	struct CTimestampOptions
	{
		NContainer::TCVector<NStr::CStr> m_TimestampURLs;
		NContainer::TCVector<NContainer::CByteVector> m_TimestampTrustedCACertificates;
	};

	enum class ESignatureFormat : uint32
	{
		mc_Manifest   // File contents and manifest, with length prefixes
		, mc_Detached // One regular file, SHA-512 and a required timestamp
	};

	// Supply the ML-DSA-87 private key and its matching certificate in PEM format.
	struct CPostQuantumSigner
	{
		NContainer::CSecureByteVector m_PrivateKey;
		NContainer::CByteVector m_Certificate;
	};

	auto fg_SignFiles
		(
			NStr::CStr &&_FilePath
			, NContainer::CSecureByteVector &&_PrivateKey
			, NContainer::CByteVector &&_Certificate
			, EDigestType _Digest = EDigestType_SHA512
			, CTimestampOptions &&_TimestampOptions = {}
			, ESignatureFormat _Format = ESignatureFormat::mc_Manifest
			, CPostQuantumSigner &&_PostQuantumSigner = {}
		)
		-> NConcurrency::TCActorFunctor<NConcurrency::TCFuture<NEncoding::CEJsonSorted> ()>
	;

	enum class EVerifyFlag : uint32
	{
		mc_None                 = 0
		, mc_RequireTimestamp   = DMibBit(0)
		, mc_RequirePostQuantum = DMibBit(1)
		, mc_RequireKeyUsage    = DMibBit(2) // Require both keyUsage and extendedKeyUsage on the classical signing certificate.

		, mc_Default = mc_RequireTimestamp | mc_RequirePostQuantum
	};

	struct CVerifyOptions
	{
		EVerifyFlag m_Flags = EVerifyFlag::mc_Default;
		NContainer::TCVector<NContainer::CByteVector> m_TimestampTrustedCACertificates = {};
		NContainer::TCVector<NContainer::CByteVector> m_PostQuantumTrustedCACertificates = {}; // Trusted SLH-DSA-SHAKE-256f issuer certificates in PEM format.
		NContainer::TCVector<NContainer::CByteVector> m_PostQuantumCertificates = {};          // ML-DSA-87 certificates referenced by SHA-512 digest.
		NContainer::TCVector<CPublicKeySetting> m_AllowedKeyTypes = {};                        // Applies to the entire classical chain. Empty disables this filter.
	};

	// Raw file contents for ESignatureFormat::mc_Detached.
	struct CDetachedSignature
	{
		NContainer::CByteVector m_Signature;              // .sig
		NContainer::CByteVector m_Certificate;            // .crt
		NContainer::CByteVector m_TimestampToken;         // .tst
		NContainer::CByteVector m_PostQuantumSignature;   // .pq.sig
		NContainer::CByteVector m_PostQuantumCertificate; // .pq.crt
	};

	void fg_VerifyDetachedSignature
		(
			NContainer::CByteVector const &_Content
			, CDetachedSignature const &_Signature
			, NContainer::TCVector<NContainer::CByteVector> const &_TrustedCACertificates
			, CVerifyOptions const &_VerifyOptions
		)
	;

	NContainer::CByteVector fg_ExtractPostQuantumCertificate(NEncoding::CEJsonSorted &o_SignatureJson);

	auto fg_VerifyFiles
		(
			NStr::CStr &&_FilePath
			, NEncoding::CEJsonSorted &&_SignatureJson
			, NContainer::TCVector<NContainer::CByteVector> &&_TrustedCACertificates
			, CVerifyOptions &&_VerifyOptions = {}
		)
		-> NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> ()>
	;
}

#ifndef DMibPNoShortCuts
using namespace NMib::NCryptography;
#endif
