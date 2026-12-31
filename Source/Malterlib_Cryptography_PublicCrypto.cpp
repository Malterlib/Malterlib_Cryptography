// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Cryptography_PublicCrypto.h"
#include "Malterlib_Cryptography_Certificate.h"

#include <Mib/Cryptography/BoringSSL>

namespace NMib::NCryptography
{
	using namespace NBoringSSL;

	CPublicKeySettings_RSA::CPublicKeySettings_RSA(uint32 _KeyLength)
		: m_KeyLength(_KeyLength)
	{
	}

	// Names are stored in files and secrets, so they must not change. fg_PublicKeySettingFromString reads them.
	NStr::CStr fg_PublicKeySettingToString(CPublicKeySetting const &_KeySetting)
	{
		switch (_KeySetting.f_GetTypeID())
		{
		case EPublicKeyType::mc_RSA: return NStr::fg_Format("RSA-{}", _KeySetting.f_Get<EPublicKeyType::mc_RSA>().m_KeyLength);
		case EPublicKeyType::mc_EC_Secp256r1: return "secp256r1";
		case EPublicKeyType::mc_EC_Secp384r1: return "secp384r1";
		case EPublicKeyType::mc_EC_Secp521r1: return "secp521r1";
		case EPublicKeyType::mc_EC_X25519: return "X25519";
		case EPublicKeyType::mc_MlDsa_44: return "ML-DSA-44";
		case EPublicKeyType::mc_MlDsa_65: return "ML-DSA-65";
		case EPublicKeyType::mc_MlDsa_87: return "ML-DSA-87";
		case EPublicKeyType::mc_SlhDsa_Sha2_128s: return "SLH-DSA-SHA2-128s";
		case EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256: return "SLH-DSA-SHA2-128s-with-SHA256";
		case EPublicKeyType::mc_SlhDsa_Shake_256f: return "SLH-DSA-SHAKE-256f";
		}

		DMibErrorCryptography("Unknown public key type");
	}

	CPublicKeySetting fg_PublicKeySettingFromString(NStr::CStr const &_Name)
	{
		if (_Name.f_StartsWith("RSA-"))
		{
			CPublicKeySetting Setting = CPublicKeySettings_RSA(_Name.f_RemovePrefix("RSA-").f_ToInt(uint32(0)));
			if (Setting.f_Get<EPublicKeyType::mc_RSA>().m_KeyLength && fg_PublicKeySettingToString(Setting) == _Name)
				return Setting;
		}

		for
		(
			auto const &Setting :
			{
				CPublicKeySetting(CPublicKeySettings_EC_Secp256r1{})
				, CPublicKeySetting(CPublicKeySettings_EC_Secp384r1{})
				, CPublicKeySetting(CPublicKeySettings_EC_Secp521r1{})
				, CPublicKeySetting(CPublicKeySettings_EC_X25519{})
				, CPublicKeySetting(CPublicKeySettings_MlDsa_44{})
				, CPublicKeySetting(CPublicKeySettings_MlDsa_65{})
				, CPublicKeySetting(CPublicKeySettings_MlDsa_87{})
				, CPublicKeySetting(CPublicKeySettings_SlhDsa_Sha2_128s{})
				, CPublicKeySetting(CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256{})
				, CPublicKeySetting(CPublicKeySettings_SlhDsa_Shake_256f{})
			}
		)
		{
			if (fg_PublicKeySettingToString(Setting) == _Name)
				return Setting;
		}

		DMibErrorCryptography(NStr::fg_Format("Unknown public key type '{}'", _Name));
	}

	NContainer::CSecureByteVector CPublicCrypto::fs_GetPublicKeyFromPrivateKey(NContainer::CSecureByteVector const &_PrivateKey)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					EVP_PKEY *pKey = fg_LoadPrivateKeyFromDER(_PrivateKey);
					auto Cleanup1 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;

					return fg_ConvertPublicKeyToDER(pKey);
				}
			)
		;
	}

	/// Converts a PEM private key, PKCS #1 or PKCS #8, to the DER form the other functions take. Throws for an encrypted or invalid key.
	NContainer::CSecureByteVector CPublicCrypto::fs_ConvertToDer_PrivateKey(NContainer::CSecureByteVector const &_PemPrivateKey)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					EVP_PKEY *pKey = fg_LoadPrivateKey(_PemPrivateKey);
					auto Cleanup = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;

					return fg_ConvertPrivateKeyToDER(pKey);
				}
			)
		;
	}

	CPublicCrypto::CPublicKeyParameters CPublicCrypto::fs_GetPublicKeyParameters(NContainer::CSecureByteVector const &_Key)
	{
		EVP_PKEY *pKey = fg_LoadPublicKeyFromDER(_Key);
		auto Cleanup1 = g_OnScopeExit / [&]
			{
				EVP_PKEY_free(pKey);
			}
		;

		umint ExpectedBytes = (EVP_PKEY_bits(pKey) + 7) / 8;

		auto fConvertBigNum = [&](BIGNUM const *_pBigNum, bool _bPad) -> NContainer::CSecureByteVector
			{
				NContainer::CSecureByteVector Output;

				umint nBytes = BN_num_bytes(_pBigNum);

				if (_bPad)
				{
					if (nBytes > ExpectedBytes)
						DMibErrorCryptography("Invalid EC key point which is too big");

					Output.f_SetLen(ExpectedBytes);

					for (umint iByte = 0; iByte < (ExpectedBytes - nBytes); ++iByte)
						Output[iByte] = 0;

					BN_bn2bin(_pBigNum, Output.f_GetArray() + (ExpectedBytes - nBytes));
				}
				else
				{
					Output.f_SetLen(nBytes);
					BN_bn2bin(_pBigNum, Output.f_GetArray());
				}

				return Output;
			}
		;

		if (EC_KEY *pECKey = EVP_PKEY_get0_EC_KEY(pKey))
		{
			EC_POINT const *pPublicKey = EC_KEY_get0_public_key(pECKey);

			BIGNUM *pCoordinateX = BN_new();
			BIGNUM *pCoordinateY = BN_new();

			auto Cleanup = g_OnScopeExit / [&]
				{
					BN_free(pCoordinateX);
					BN_free(pCoordinateY);
				}
			;

			ERR_clear_error();
			if (!EC_POINT_get_affine_coordinates_GFp(EC_KEY_get0_group(pECKey), pPublicKey, pCoordinateX, pCoordinateY, nullptr))
				DMibErrorCryptography(fg_GetExceptionStr("Error getting EC public key point coordinates"));

			CPublicKeyParameters_EC Params;
			Params.m_CoordinateX = fConvertBigNum(pCoordinateX, true);
			Params.m_CoordinateY = fConvertBigNum(pCoordinateY, true);

			return fg_Move(Params);
		}
		else if (RSA *pRSA = EVP_PKEY_get0_RSA(pKey))
		{
			BIGNUM const *pModulus, *pExponent;
			RSA_get0_key(pRSA, &pModulus, &pExponent, nullptr);

			CPublicKeyParameters_RSA Params;
			Params.m_Modulus = fConvertBigNum(pModulus, false);
			Params.m_Exponent = fConvertBigNum(pExponent, false);

			return fg_Move(Params);
		}
		else
			DMibErrorCryptography("Unsupported key type");
	}

	// Supply the RSA modulus and public exponent as unsigned big-endian integers. The result is a DER-encoded SubjectPublicKeyInfo.
	// The function throws CExceptionCryptography for other key types or if BoringSSL cannot construct or encode the key.
	NContainer::CSecureByteVector CPublicCrypto::fs_GetPublicKeyDataFromParameters(CPublicKeyParameters const &_Parameters)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					if (!_Parameters.f_IsOfType<CPublicKeyParameters_RSA>())
						DMibErrorCryptography("fs_GetPublicKeyDataFromParameters requires RSA parameters");

					auto const &RsaParams = _Parameters.f_GetAsType<CPublicKeyParameters_RSA>();

					ERR_clear_error();
					BIGNUM *pModulus = BN_bin2bn(RsaParams.m_Modulus.f_GetArray(), aint(RsaParams.m_Modulus.f_GetLen()), nullptr);
					auto CleanupModulus = g_OnScopeExit / [&]
						{
							BN_free(pModulus);
						}
					;
					BIGNUM *pExponent = BN_bin2bn(RsaParams.m_Exponent.f_GetArray(), aint(RsaParams.m_Exponent.f_GetLen()), nullptr);
					auto CleanupExponent = g_OnScopeExit / [&]
						{
							BN_free(pExponent);
						}
					;
					if (!pModulus || !pExponent)
						DMibErrorCryptography(fg_GetExceptionStr("Could not read the RSA modulus or public exponent"));

					// The DER encoder can write keys that the decoder rejects. RSA_new_public_key checks the modulus and exponent as the decoder does.
					RSA *pRSA = RSA_new_public_key(pModulus, pExponent);
					auto CleanupRSA = g_OnScopeExit / [&]
						{
							RSA_free(pRSA);
						}
					;
					if (!pRSA)
						DMibErrorCryptography(fg_GetExceptionStr("Could not construct an RSA public key from the supplied modulus and public exponent"));

					EVP_PKEY *pKey = EVP_PKEY_new();
					auto CleanupKey = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;
					if (!pKey)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_PKEY_new failed"));

					// EVP_PKEY_assign_RSA transfers ownership of pRSA to pKey only on success.
					if (!EVP_PKEY_assign_RSA(pKey, pRSA))
						DMibErrorCryptography(fg_GetExceptionStr("EVP_PKEY_assign_RSA failed"));
					pRSA = nullptr;

					return fg_ConvertPublicKeyToDER(pKey);
				}
			)
		;
	}

	NContainer::CSecureByteVector CPublicCrypto::fs_SignMessage(NContainer::CSecureByteVector const &_Message, NContainer::CSecureByteVector const &_KeyData, EDigestType _Digest)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					EVP_PKEY *pKey = fg_LoadPrivateKeyFromDER(_KeyData);
					auto Cleanup1 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;

					EVP_MD const *pMd = fg_GetDigest(_Digest, pKey);
					ERR_clear_error();
					EVP_MD_CTX *pCtx = EVP_MD_CTX_create();
					if (!pCtx)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_MD_CTX_create failed"));
					auto Cleanup2 = g_OnScopeExit / [&]
						{
							EVP_MD_CTX_destroy(pCtx);
						}
					;

					NContainer::CSecureByteVector Signature;
					ERR_clear_error();
					if (EVP_DigestSignInit(pCtx, NULL, pMd, NULL, pKey) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestSignInit failed"));

					// Use the one-shot API because EVP_DigestSignUpdate rejects keys that require the whole message.
					ERR_clear_error();
					size_t Len;
					if (EVP_DigestSign(pCtx, nullptr, &Len, _Message.f_GetArray(), _Message.f_GetLen()) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot determine the message signature size"));

					ERR_clear_error();
					if (EVP_DigestSign(pCtx, Signature.f_GetArray(Len), &Len, _Message.f_GetArray(), _Message.f_GetLen()) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot sign the message"));

					Signature.f_SetLen(Len);
					return Signature;
				}
			)
		;
	}

	NContainer::CSecureByteVector CPublicCrypto::fs_SignMessageRawSignature(NContainer::CSecureByteVector const &_Message, NContainer::CSecureByteVector const &_KeyData, EDigestType _Digest)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					EVP_PKEY *pKey = fg_LoadPrivateKeyFromDER(_KeyData);
					auto Cleanup1 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;

					EVP_MD const *pMd = fg_GetDigest(_Digest, pKey);
					ERR_clear_error();
					EVP_MD_CTX *pCtx = EVP_MD_CTX_create();
					if (!pCtx)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_MD_CTX_create failed"));

					auto Cleanup2 = g_OnScopeExit / [&]
						{
							EVP_MD_CTX_destroy(pCtx);
						}
					;

					NContainer::CSecureByteVector Signature;

					if (EC_KEY *pECKey = EVP_PKEY_get0_EC_KEY(pKey))
					{
						umint ExpectedBytes = (EVP_PKEY_bits(pKey) + 7) / 8;

						ERR_clear_error();
						NContainer::CSecureByteVector Digest;
						unsigned int Size = 0;
						if (EVP_Digest(_Message.f_GetArray(), _Message.f_GetLen(), Digest.f_GetArray(EVP_MD_size(pMd)), &Size, pMd, nullptr) != 1)
							DMibErrorCryptography(fg_GetExceptionStr("Error computing digest"));
						if (Size > Digest.f_GetLen())
							DMibError("Size of hash exceeded maximum hash size");

						ERR_clear_error();
						ECDSA_SIG *pSignature = ECDSA_do_sign(Digest.f_GetArray(), Digest.f_GetLen(), pECKey);
						if (!pSignature)
							DMibErrorCryptography(fg_GetExceptionStr("Signing failed"));
						auto Cleanup3 = g_OnScopeExit / [&]
							{
								ECDSA_SIG_free(pSignature);
							}
						;

						Signature.f_SetLen(ExpectedBytes * 2);

						BIGNUM const *pComponentR, *pComponentS;
						ECDSA_SIG_get0(pSignature, &pComponentR, &pComponentS);

						umint nBytesComporentR = BN_num_bytes(pComponentR);
						umint nBytesComporentS = BN_num_bytes(pComponentS);

						if (nBytesComporentR > ExpectedBytes || nBytesComporentS > ExpectedBytes)
							DMibErrorCryptography("Invalid number of bytes in EC signature component");

						// f_SetLen leaves the bytes uninitialized, so a component shorter than ExpectedBytes has to be padded with zeros
						BN_bn2bin_padded(Signature.f_GetArray(), ExpectedBytes, pComponentR);
						BN_bn2bin_padded(Signature.f_GetArray() + ExpectedBytes, ExpectedBytes, pComponentS);
					}
					else if (EVP_PKEY_get0_RSA(pKey))
					{
						ERR_clear_error();
						if (EVP_DigestSignInit(pCtx, NULL, pMd, NULL, pKey) != 1)
							DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestSignInit failed"));

						ERR_clear_error();
						if (EVP_DigestSignUpdate(pCtx, _Message.f_GetArray(), _Message.f_GetLen()) != 1)
							DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestSignUpdate failed"));

						ERR_clear_error();
						size_t Len;
						if (EVP_DigestSignFinal(pCtx, nullptr, &Len) != 1)
							DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestSignFinal failed"));

						ERR_clear_error();
						if (EVP_DigestSignFinal(pCtx, Signature.f_GetArray(Len), &Len) != 1)
							DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestSignFinal failed"));

						Signature.f_SetLen(Len);
						return Signature;
					}
					else
						DMibErrorCryptography("Unsupported key type");
					return Signature;
				}
			)
		;
	}

	auto CPublicCrypto::fs_VerifySignature
		(
			NContainer::CSecureByteVector const &_Message
			, NContainer::CSecureByteVector const &_KeyData
			, NContainer::CSecureByteVector const &_Signature
			, EDigestType _Digest
		)
		-> bool
	{
		return fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					EVP_PKEY *pKey = fg_LoadPublicKeyFromDER(_KeyData);
					auto Cleanup1 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;
					EVP_MD const *pMd = fg_GetDigest(_Digest, pKey);

					ERR_clear_error();
					EVP_MD_CTX *pCtx = EVP_MD_CTX_create();
					if (!pCtx)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_MD_CTX_create failed"));
					auto Cleanup2 = g_OnScopeExit / [&]
						{
							EVP_MD_CTX_destroy(pCtx);
						}
					;

					NContainer::CSecureByteVector Digest;

					ERR_clear_error();
					if (EVP_DigestVerifyInit(pCtx, NULL, pMd, NULL, pKey) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("EVP_DigestVerifyInit failed"));

					ERR_clear_error();
					int Result = EVP_DigestVerify(pCtx, _Signature.f_GetArray(), _Signature.f_GetLen(), _Message.f_GetArray(), _Message.f_GetLen());
					if (Result & ~0x01)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot verify the message signature"));
					return Result == 1;
				}
			)
		;
	}

	void CPublicCrypto::fs_GenerateKeys(NContainer::CSecureByteVector &o_PrivateKeyData, NContainer::CSecureByteVector &o_PublicKeyData, CPublicKeySetting const &_KeySetting)
	{
		fg_RunProtectRegisters
			(
				[&]() -> decltype(auto)
				{
					CCertificateOptions Options;
					Options.m_KeySetting = _KeySetting;

					EVP_PKEY *pKey = fg_GenerateKey(Options);
					auto Cleanup0 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;
					switch (_KeySetting.f_GetTypeID())
					{
					case EPublicKeyType::mc_EC_Secp256r1:
					case EPublicKeyType::mc_EC_Secp384r1:
					case EPublicKeyType::mc_EC_Secp521r1:
					case EPublicKeyType::mc_EC_X25519:
						ERR_clear_error();
						if (!EVP_PKEY_get0_EC_KEY(pKey)) //Did we get one?
							DMibErrorCryptography(fg_GetExceptionStr("Error getting EC_Key"));
						break;
					case EPublicKeyType::mc_RSA:
					case EPublicKeyType::mc_MlDsa_44:
					case EPublicKeyType::mc_MlDsa_65:
					case EPublicKeyType::mc_MlDsa_87:
					case EPublicKeyType::mc_SlhDsa_Sha2_128s:
					case EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256:
					case EPublicKeyType::mc_SlhDsa_Shake_256f:
						break;
					}

					o_PrivateKeyData = fg_ConvertPrivateKeyToDER(pKey);
					o_PublicKeyData = fg_ConvertPublicKeyToDER(pKey);
				}
			)
		;
	}

	CPublicKeySetting CPublicCrypto::fs_PublicKeySettingsFromPrivateKey(NContainer::CSecureByteVector const &_Key)
	{
		return fg_RunProtectRegisters
			(
				[&]() -> CPublicKeySetting
				{
					// Keys arrive both as DER (CPublicCrypto's own format) and as PEM (trust manager
					// storage); DER always starts with an ASN.1 SEQUENCE octet
					EVP_PKEY *pKey = !_Key.f_IsEmpty() && _Key[0] == 0x30 ? fg_LoadPrivateKeyFromDER(_Key) : fg_LoadPrivateKey(_Key);
					auto Cleanup1 = g_OnScopeExit / [&]
						{
							EVP_PKEY_free(pKey);
						}
					;

					auto KeyType = EVP_PKEY_id(pKey);

					switch (KeyType)
					{
					case EVP_PKEY_RSA: return CPublicKeySettings_RSA{uint32(EVP_PKEY_bits(pKey))};
					case EVP_PKEY_ML_DSA_44: return CPublicKeySettings_MlDsa_44{};
					case EVP_PKEY_ML_DSA_65: return CPublicKeySettings_MlDsa_65{};
					case EVP_PKEY_ML_DSA_87: return CPublicKeySettings_MlDsa_87{};
					case EVP_PKEY_SLH_DSA_SHA2_128S: return CPublicKeySettings_SlhDsa_Sha2_128s{};
					case EVP_PKEY_SLH_DSA_SHA2_128S_WITH_SHA256: return CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256{};
					case EVP_PKEY_SLH_DSA_SHAKE_256F: return CPublicKeySettings_SlhDsa_Shake_256f{};
					case EVP_PKEY_EC:
						{
							if (EC_KEY *pECKey = EVP_PKEY_get0_EC_KEY(pKey))
							{
								switch (EC_GROUP_get_curve_name(EC_KEY_get0_group(pECKey)))
								{
								case NID_secp521r1: return CPublicKeySettings_EC_Secp521r1{};
								case NID_secp384r1: return CPublicKeySettings_EC_Secp384r1{};
								case NID_X9_62_prime256v1: return CPublicKeySettings_EC_Secp256r1{};
								case NID_X25519: return CPublicKeySettings_EC_X25519{};
								}
							}
						}
						break;
					default: break;
					}
					DMibErrorCryptography("Unsupported key type");
				}
			)
		;
	}

	EDigestType fg_GetAutomaticDigestType(CPublicKeySetting const &_KeySetting)
	{
		switch (_KeySetting.f_GetTypeID())
		{
		case EPublicKeyType::mc_RSA:
			{
				// Match RSA_size rounding before applying digest thresholds.
				auto KeyLength = ((_KeySetting.f_Get<EPublicKeyType::mc_RSA>().m_KeyLength + 7) / 8) * 8;
				if (KeyLength >= 12288)
					return EDigestType_SHA512;
				else if (KeyLength >= 4096)
					return EDigestType_SHA384;
				else
					return EDigestType_SHA256;
			}
		case EPublicKeyType::mc_EC_Secp521r1: return EDigestType_SHA512;
		case EPublicKeyType::mc_EC_Secp384r1: return EDigestType_SHA384;
		case EPublicKeyType::mc_EC_Secp256r1: return EDigestType_SHA256;
		case EPublicKeyType::mc_EC_X25519: return EDigestType_SHA256;
		case EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256: return EDigestType_SHA256;
		case EPublicKeyType::mc_MlDsa_44:
		case EPublicKeyType::mc_MlDsa_65:
		case EPublicKeyType::mc_MlDsa_87:
		case EPublicKeyType::mc_SlhDsa_Sha2_128s:
		case EPublicKeyType::mc_SlhDsa_Shake_256f:
			return EDigestType_None; // The signature algorithm handles hashing.
		}
		DMibErrorCryptography("Unsupported key setting");
	}
}
