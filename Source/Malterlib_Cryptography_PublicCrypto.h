// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include "Malterlib_Cryptography_MessageAuthentication.h"
#include "Malterlib_Cryptography_Exception.h"

#include <Mib/Storage/Variant>

namespace NMib::NCryptography
{
	enum class EPublicKeyType : uint32
	{
		mc_RSA                           // Depends on the key length: 3072 bits is 128-bit classical security. None against quantum computers.
		, mc_EC_Secp256r1                // 128-bit classical security. None against quantum computers.
		, mc_EC_Secp384r1                // 192-bit classical security. None against quantum computers.
		, mc_EC_Secp521r1                // 256-bit classical security. None against quantum computers.
		, mc_EC_X25519                   // 128-bit classical security. None against quantum computers.
		, mc_MlDsa_44                    // NIST category 2, comparable to finding a SHA-256 collision.
		, mc_MlDsa_65                    // NIST category 3, comparable to breaking AES-192.
		, mc_MlDsa_87                    // NIST category 5, comparable to breaking AES-256.
		, mc_SlhDsa_Sha2_128s            // NIST category 1, comparable to breaking AES-128.
		, mc_SlhDsa_Sha2_128s_WithSha256 // NIST category 1, comparable to breaking AES-128.
		, mc_SlhDsa_Shake_256f           // NIST category 5, comparable to breaking AES-256.
	};

	struct CPublicKeySettings_RSA
	{
		CPublicKeySettings_RSA() = default;
		explicit CPublicKeySettings_RSA(uint32 _KeyLength);

		auto operator <=> (CPublicKeySettings_RSA const &_Right) const noexcept = default;

		uint32 m_KeyLength = 4096;
	};

	struct CPublicKeySettings_EC_Secp256r1
	{
		auto operator <=> (CPublicKeySettings_EC_Secp256r1 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_EC_Secp384r1
	{
		auto operator <=> (CPublicKeySettings_EC_Secp384r1 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_EC_Secp521r1
	{
		auto operator <=> (CPublicKeySettings_EC_Secp521r1 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_EC_X25519
	{
		auto operator <=> (CPublicKeySettings_EC_X25519 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_MlDsa_44
	{
		auto operator <=> (CPublicKeySettings_MlDsa_44 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_MlDsa_65
	{
		auto operator <=> (CPublicKeySettings_MlDsa_65 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_MlDsa_87
	{
		auto operator <=> (CPublicKeySettings_MlDsa_87 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_SlhDsa_Sha2_128s
	{
		auto operator <=> (CPublicKeySettings_SlhDsa_Sha2_128s const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256
	{
		auto operator <=> (CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256 const &_Right) const noexcept = default;
	};

	struct CPublicKeySettings_SlhDsa_Shake_256f
	{
		auto operator <=> (CPublicKeySettings_SlhDsa_Shake_256f const &_Right) const noexcept = default;
	};

	using CPublicKeySetting = NStorage::TCStreamableVariant
		<
			EPublicKeyType
			, NStorage::TCMember<CPublicKeySettings_RSA, EPublicKeyType::mc_RSA>
			, NStorage::TCMember<CPublicKeySettings_EC_Secp256r1, EPublicKeyType::mc_EC_Secp256r1>
			, NStorage::TCMember<CPublicKeySettings_EC_Secp384r1, EPublicKeyType::mc_EC_Secp384r1>
			, NStorage::TCMember<CPublicKeySettings_EC_Secp521r1, EPublicKeyType::mc_EC_Secp521r1>
			, NStorage::TCMember<CPublicKeySettings_EC_X25519, EPublicKeyType::mc_EC_X25519>
			, NStorage::TCMember<CPublicKeySettings_MlDsa_44, EPublicKeyType::mc_MlDsa_44>
			, NStorage::TCMember<CPublicKeySettings_MlDsa_65, EPublicKeyType::mc_MlDsa_65>
			, NStorage::TCMember<CPublicKeySettings_MlDsa_87, EPublicKeyType::mc_MlDsa_87>
			, NStorage::TCMember<CPublicKeySettings_SlhDsa_Sha2_128s, EPublicKeyType::mc_SlhDsa_Sha2_128s>
			, NStorage::TCMember<CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256, EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256>
			, NStorage::TCMember<CPublicKeySettings_SlhDsa_Shake_256f, EPublicKeyType::mc_SlhDsa_Shake_256f>
		>
	;

	struct CPublicCrypto
	{
		struct CPublicKeyParameters_RSA
		{
			NContainer::CSecureByteVector m_Modulus;
			NContainer::CSecureByteVector m_Exponent;
		};

		struct CPublicKeyParameters_EC
		{
			NContainer::CSecureByteVector m_CoordinateX;
			NContainer::CSecureByteVector m_CoordinateY;
		};

		using CPublicKeyParameters = NStorage::TCVariant<CPublicKeyParameters_RSA, CPublicKeyParameters_EC>;

		static auto fs_SignMessage(NContainer::CSecureByteVector const &_Message, NContainer::CSecureByteVector const &_KeyData, EDigestType _Digest = EDigestType_Automatic)
			-> NContainer::CSecureByteVector
		;

		static auto fs_SignMessageRawSignature(NContainer::CSecureByteVector const &_Message, NContainer::CSecureByteVector const &_KeyData, EDigestType _Digest = EDigestType_Automatic)
			-> NContainer::CSecureByteVector
		;

		static NContainer::CSecureByteVector fs_GetPublicKeyFromPrivateKey(NContainer::CSecureByteVector const &_PrivateKey);
		static NContainer::CSecureByteVector fs_ConvertToDer_PrivateKey(NContainer::CSecureByteVector const &_PemPrivateKey);
		static CPublicKeyParameters fs_GetPublicKeyParameters(NContainer::CSecureByteVector const &_Key);
		static NContainer::CSecureByteVector fs_GetPublicKeyDataFromParameters(CPublicKeyParameters const &_Parameters);
		static CPublicKeySetting fs_PublicKeySettingsFromPrivateKey(NContainer::CSecureByteVector const &_Key);

		static auto fs_VerifySignature
			(
				NContainer::CSecureByteVector const &_Message
				, NContainer::CSecureByteVector const &_KeyData
				, NContainer::CSecureByteVector const &_Signature
				, EDigestType _Digest = EDigestType_Automatic
			)
			-> bool
		;

		static void fs_GenerateKeys
			(
				NContainer::CSecureByteVector &o_PrivateKeyData
				, NContainer::CSecureByteVector &o_PublicKeyData
				, CPublicKeySetting const &_KeySetting = CPublicKeySettings_EC_Secp521r1{}
			)
		;
	};

	EDigestType fg_GetAutomaticDigestType(CPublicKeySetting const &_KeySetting);
	NStr::CStr fg_PublicKeySettingToString(CPublicKeySetting const &_KeySetting);
	CPublicKeySetting fg_PublicKeySettingFromString(NStr::CStr const &_Name);
}

#ifndef DMibPNoShortCuts
using namespace NMib::NCryptography;
#endif
