// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Cryptography_BoringSSL.h"

namespace NMib::NCryptography
{
}

extern "C"
{
#if (DMibConfig_MemoryManager_Stats_EnableCategories || DMibConfig_MemoryManager_Stats_EnableCallstack)
	void *OPENSSL_malloc(size_t _Size)
	{
		return NMib::NMemory::CAllocator_NonTrackedHeap::f_Alloc(_Size);
	}

	void OPENSSL_free(void *_pPtr)
	{
		if (!_pPtr)
			return;

		umint Size = NMib::NMemory::CAllocator_NonTrackedHeap::f_Size(_pPtr);
		OPENSSL_cleanse(_pPtr, Size);

		return NMib::NMemory::CAllocator_NonTrackedHeap::f_Free(_pPtr, Size);
	}

	void *OPENSSL_realloc(void *_pPtr, size_t _NewSize)
	{
		if (_pPtr == NULL)
			return NMib::NMemory::CAllocator_NonTrackedHeap::f_Alloc(_NewSize);

		size_t OldSize = NMib::NMemory::CAllocator_NonTrackedHeap::f_Size(_pPtr);

		void *pMem = NMib::NMemory::CAllocator_NonTrackedHeap::f_Alloc(_NewSize);
		if (!pMem)
			return pMem;

		size_t ToCopy = _NewSize;
		if (OldSize < ToCopy)
			ToCopy = OldSize;

		memcpy(pMem, _pPtr, ToCopy);
		// The old block may contain key material and must be wiped before release.
		OPENSSL_free(_pPtr);

		return pMem;
	}
#else
	void *OPENSSL_malloc(size_t _Size)
	{
		return NMib::NMemory::fg_Alloc(_Size);
	}

	void OPENSSL_free(void *_pPtr)
	{
		if (!_pPtr)
			return;

		umint Size = NMib::NMemory::fg_Size(_pPtr);
		OPENSSL_cleanse(_pPtr, Size);

		return NMib::NMemory::fg_Free(_pPtr, Size);
	}

	void *OPENSSL_realloc(void *_pPtr, size_t _NewSize)
	{
		if (_pPtr == NULL)
			return NMib::NMemory::fg_Alloc(_NewSize);

		size_t OldSize = NMib::NMemory::fg_Size(_pPtr);

		void *pMem = NMib::NMemory::fg_Alloc(_NewSize);
		if (!pMem)
			return pMem;

		size_t ToCopy = _NewSize;
		if (OldSize < ToCopy)
			ToCopy = OldSize;

		memcpy(pMem, _pPtr, ToCopy);
		// The old block may contain key material and must be wiped before release.
		OPENSSL_free(_pPtr);

		return pMem;
	}
#endif
	void *OPENSSL_zalloc(size_t _Size)
	{
		void *pMemory = OPENSSL_malloc(_Size);
		if (pMemory != NULL)
			memset(pMemory, 0, _Size);
		return pMemory;
	}

	void *OPENSSL_calloc(size_t _nMembers, size_t _Size)
	{
		if (_Size != 0 && _nMembers > SIZE_MAX / _Size)
		{
			OPENSSL_PUT_ERROR(CRYPTO, ERR_R_OVERFLOW);
			return NULL;
		}
		return OPENSSL_zalloc(_nMembers * _Size);
	}
}

namespace NMib::NCryptography::NBoringSSL
{
	namespace
	{
		struct CBoringSSLInit
		{
			CBoringSSLInit();
		};

		CBoringSSLInit::CBoringSSLInit()
		{
			fg_RunProtectRegisters
				(
					[&]() -> decltype(auto)
					{
						SSL_library_init();
					}
				)
			;
		}

		constinit NStorage::TCAggregate<CBoringSSLInit> g_SSLLowLevel = {DAggregateInit};
	}

	NStr::CStr fg_GetErrors()
	{
		NStr::CStr Errors;
		auto fAddError = [&](char const *_pError, size_t _StringLength)
			{
				NStr::fg_AddStrSep(Errors, NStr::CStr(_pError, _StringLength), DMibNewLine);
			}
		;
		using CAddErrorType = decltype(fAddError);

		ERR_print_errors_cb
			(
				[](char const *_pError, size_t _StringLength, void *_pContext) -> int
				{
					(*((CAddErrorType *)_pContext))(_pError, _StringLength);
					return 1;
				}
				, &fAddError
			)
		;

		return Errors;
	}

	void fg_Init()
	{
		*g_SSLLowLevel;
	}

	NStr::CStr fg_GetExceptionStr(NStr::CStr const &_Description)
	{
		NStr::CStr Errors = fg_GetErrors();

		if (Errors.f_IsEmpty())
			return _Description;

		return fg_Format("{}: {}", _Description, Errors);
	}

	EVP_CIPHER const *fg_GetCipher(ECryptoType _Crypto)
	{
		switch (_Crypto)
		{
		case ECryptoType_AES_256_CBC: return EVP_aes_256_cbc();
		case ECryptoType_AES_128_CBC: return EVP_aes_128_cbc();
		case ECryptoType_AES_256_OFB: return EVP_aes_256_ofb();
		case ECryptoType_AES_128_OFB: return EVP_aes_128_ofb();
		case ECryptoType_DES_EDE3_CBC: return EVP_des_ede3_cbc();
		case ECryptoType_AES_256_ECB: return EVP_aes_256_ecb();
		case ECryptoType_AES_128_ECB: return EVP_aes_128_ecb();
		//case ECryptoType_AES_128_CTR: return EVP_aes_128_ctr();
		//case ECryptoType_AES_256_CTR: return EVP_aes_256_ctr();
		//case ECryptoType_AES_256_XTS: return EVP_aes_256_xts();
		default: DMibErrorCryptography(fg_GetExceptionStr("Unknown cipher"));
		}
	}

	EVP_MD const *fg_GetDigest(EDigestType _Digest)
	{
		switch (_Digest)
		{
		case EDigestType_SHA256: return EVP_sha256();
		case EDigestType_SHA384: return EVP_sha384();
		case EDigestType_SHA512: return EVP_sha512();
		case EDigestType_SHA224: return EVP_sha224();
		case EDigestType_MD4: return EVP_md4();
		case EDigestType_MD5: return EVP_md5();
		case EDigestType_SHA1: return EVP_sha1();
		case EDigestType_SHA256_16: return EVP_sha256();
		default: DMibErrorCryptography(fg_GetExceptionStr("Unknown digest"));
		}
	}

	namespace
	{
		struct CPostQuantumAlgorithm
		{
			EPublicKeyType m_KeyType;
			int m_EVPType;
			EVP_PKEY_ALG const *(*m_fGetAlgorithm)();
		};

		constexpr CPostQuantumAlgorithm gc_PostQuantumAlgorithms[] =
			{
				{EPublicKeyType::mc_MlDsa_44, EVP_PKEY_ML_DSA_44, &EVP_pkey_ml_dsa_44}
				, {EPublicKeyType::mc_MlDsa_65, EVP_PKEY_ML_DSA_65, &EVP_pkey_ml_dsa_65}
				, {EPublicKeyType::mc_MlDsa_87, EVP_PKEY_ML_DSA_87, &EVP_pkey_ml_dsa_87}
				, {EPublicKeyType::mc_SlhDsa_Sha2_128s, EVP_PKEY_SLH_DSA_SHA2_128S, &EVP_pkey_slh_dsa_sha2_128s}
				, {EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256, EVP_PKEY_SLH_DSA_SHA2_128S_WITH_SHA256, &EVP_pkey_slh_dsa_sha2_128s_with_sha256}
				, {EPublicKeyType::mc_SlhDsa_Shake_256f, EVP_PKEY_SLH_DSA_SHAKE_256F, &EVP_pkey_slh_dsa_shake_256f}
			}
		;

		CPostQuantumAlgorithm const *fg_FindPostQuantumAlgorithm(EPublicKeyType _KeyType)
		{
			for (auto &Algorithm : gc_PostQuantumAlgorithms)
			{
				if (Algorithm.m_KeyType == _KeyType)
					return &Algorithm;
			}

			return nullptr;
		}

		CPostQuantumAlgorithm const *fg_FindPostQuantumAlgorithm(EVP_PKEY const *_pKey)
		{
			for (auto &Algorithm : gc_PostQuantumAlgorithms)
			{
				if (Algorithm.m_EVPType == EVP_PKEY_id(_pKey))
					return &Algorithm;
			}

			return nullptr;
		}

		// BoringSSL's default decoders omit SLH-DSA.
		NContainer::TCVector<EVP_PKEY_ALG const *> fg_GetExtraKeyAlgorithms()
		{
			return {EVP_pkey_slh_dsa_sha2_128s(), EVP_pkey_slh_dsa_sha2_128s_with_sha256(), EVP_pkey_slh_dsa_shake_256f()};
		}
	}

	EVP_MD const *fg_GetDigest(EDigestType _Digest, EVP_PKEY *_pKey)
	{
		// Among the ML-DSA and SLH-DSA variants, only mc_SlhDsa_Sha2_128s_WithSha256 takes a digest. The others take the whole message.
		if (auto pAlgorithm = fg_FindPostQuantumAlgorithm(_pKey))
			return pAlgorithm->m_KeyType == EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256 ? EVP_sha256() : nullptr;

		switch (_Digest)
		{
		case EDigestType_Automatic:
			{
				if (auto pRSA = EVP_PKEY_get1_RSA(_pKey))
				{
					auto RSASize = RSA_size(pRSA) * 8;
					RSA_free(pRSA);

					if (RSASize >= 12288)
						return EVP_sha512();
					else if (RSASize >= 4096)
						return EVP_sha384();
					else
						return EVP_sha256();
				}
				else if (auto pECKey = EVP_PKEY_get1_EC_KEY(_pKey))
				{
					auto CurveName = EC_GROUP_get_curve_name(EC_KEY_get0_group(pECKey));
					EC_KEY_free(pECKey);

					switch (CurveName)
					{
					case NID_secp521r1: return EVP_sha512();
					case NID_secp384r1: return EVP_sha384();
					case NID_X9_62_prime256v1:
					case NID_X25519:
						return EVP_sha256();
					}
				}
				return EVP_sha384();
			}
		case EDigestType_SHA256: return EVP_sha256();
		case EDigestType_SHA384: return EVP_sha384();
		case EDigestType_SHA512: return EVP_sha512();

		case EDigestType_SHA224:
		case EDigestType_SHA1:
		case EDigestType_SHA256_16:
		case EDigestType_MD5:
		case EDigestType_MD4:
		case EDigestType_None:
			break;
		}
		DMibNeverGetHere;
		return EVP_sha384();
	}

	CPublicKeySetting fg_GetKeySetting(EVP_PKEY const *_pKey)
	{
		auto KeyType = EVP_PKEY_id(_pKey);

		switch (KeyType)
		{
		case EVP_PKEY_RSA: return CPublicKeySettings_RSA{uint32(EVP_PKEY_bits(_pKey))};
		case EVP_PKEY_X25519: return CPublicKeySettings_EC_X25519{};
		case EVP_PKEY_ML_DSA_44: return CPublicKeySettings_MlDsa_44{};
		case EVP_PKEY_ML_DSA_65: return CPublicKeySettings_MlDsa_65{};
		case EVP_PKEY_ML_DSA_87: return CPublicKeySettings_MlDsa_87{};
		case EVP_PKEY_SLH_DSA_SHA2_128S: return CPublicKeySettings_SlhDsa_Sha2_128s{};
		case EVP_PKEY_SLH_DSA_SHA2_128S_WITH_SHA256: return CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256{};
		case EVP_PKEY_SLH_DSA_SHAKE_256F: return CPublicKeySettings_SlhDsa_Shake_256f{};
		case EVP_PKEY_EC:
			{
				if (EC_KEY *pECKey = EVP_PKEY_get0_EC_KEY(_pKey))
				{
					switch (EC_GROUP_get_curve_name(EC_KEY_get0_group(pECKey)))
					{
					case NID_secp521r1: return CPublicKeySettings_EC_Secp521r1{};
					case NID_secp384r1: return CPublicKeySettings_EC_Secp384r1{};
					case NID_X9_62_prime256v1: return CPublicKeySettings_EC_Secp256r1{};
					}
				}
			}
			break;
		default: break;
		}
		DMibErrorCryptography("Unsupported key type");
	}

	EVP_PKEY *fg_LoadPrivateKeyFromDER(NContainer::CSecureByteVector const &_Data)
	{
		ERR_clear_error();

		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_Data.f_GetArray())), _Data.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to create BIO buffer"));
		auto Cleanup0 = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		EVP_PKEY *pKey = d2i_PrivateKey_bio(pMemoryBio, nullptr);
		if (!pKey)
		{
			auto ExtraAlgorithms = fg_GetExtraKeyAlgorithms();
			pKey = EVP_PKEY_from_private_key_info(_Data.f_GetArray(), _Data.f_GetLen(), ExtraAlgorithms.f_GetArray(), ExtraAlgorithms.f_GetLen());
		}
		if (!pKey)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to read private key"));

		return pKey;
	}

	EVP_PKEY *fg_LoadPublicKeyFromDER(NContainer::CSecureByteVector const &_Data)
	{
		ERR_clear_error();

		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_Data.f_GetArray())), _Data.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to create BIO buffer"));
		auto Cleanup0 = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		EVP_PKEY *pKey = d2i_PUBKEY_bio(pMemoryBio, nullptr);
		if (!pKey)
		{
			auto ExtraAlgorithms = fg_GetExtraKeyAlgorithms();
			pKey = EVP_PKEY_from_subject_public_key_info(_Data.f_GetArray(), _Data.f_GetLen(), ExtraAlgorithms.f_GetArray(), ExtraAlgorithms.f_GetLen());
		}
		if (!pKey)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to read public key"));

		return pKey;
	}

	bool fg_IsPostQuantumKey(EVP_PKEY const *_pKey)
	{
		return fg_FindPostQuantumAlgorithm(_pKey) != nullptr;
	}

	NContainer::CSecureByteVector fg_ConvertPrivateKeyToDER(EVP_PKEY *_pKey)
	{
		if (!_pKey)
			DMibErrorCryptography("Key in nullptr");

		if (fg_IsPostQuantumKey(_pKey))
		{
			// These keys need PKCS#8 encoding. The traditional private key formats do not cover them.
			CBB Builder;
			uint8 *pDer = nullptr;
			size_t DerLen = 0;
			ERR_clear_error();
			if (!CBB_init(&Builder, 256) || !EVP_marshal_private_key(&Builder, _pKey) || !CBB_finish(&Builder, &pDer, &DerLen))
			{
				CBB_cleanup(&Builder);
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the private key as PKCS#8"));
			}
			auto CleanupDer = g_OnScopeExit / [&]
				{
					OPENSSL_free(pDer);
				}
			;

			return NContainer::CSecureByteVector(pDer, DerLen);
		}

		ERR_clear_error();
		BIO *pMemoryBio = BIO_new(BIO_s_mem());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		if (!i2d_PrivateKey_bio(pMemoryBio, _pKey))
			DMibErrorCryptography(fg_GetExceptionStr("Error writing private key to BIO"));

		NContainer::CSecureByteVector Return;
		Return.f_SetLen(BIO_number_written(pMemoryBio));
		ERR_clear_error();
		if (!BIO_read(pMemoryBio, Return.f_GetArray(), Return.f_GetLen()))
			DMibErrorCryptography(fg_GetExceptionStr("Error reading private key from BIO"));
		return Return;
	}

	NContainer::CSecureByteVector fg_ConvertPublicKeyToDER(EVP_PKEY *_pKey)
	{
		if (!_pKey)
			DMibErrorCryptography("Key in nullptr");

		ERR_clear_error();
		BIO *pMemoryBio = BIO_new(BIO_s_mem());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		if (!i2d_PUBKEY_bio(pMemoryBio, _pKey))
			DMibErrorCryptography(fg_GetExceptionStr("Error writing public key to BIO"));

		NContainer::CSecureByteVector Return;
		Return.f_SetLen(BIO_number_written(pMemoryBio));
		ERR_clear_error();
		if (!BIO_read(pMemoryBio, Return.f_GetArray(), Return.f_GetLen()))
			DMibErrorCryptography(fg_GetExceptionStr("Error reading private key from BIO"));
		return Return;
	}

	// The caller owns the returned key and must release it with EVP_PKEY_free.
	EVP_PKEY *fg_GenerateKey(CCertificateOptions const &_Options)
	{
		if (auto pAlgorithm = fg_FindPostQuantumAlgorithm(_Options.m_KeySetting.f_GetTypeID()))
		{
			ERR_clear_error();
			EVP_PKEY *pPostQuantumKey = EVP_PKEY_generate_from_alg(pAlgorithm->m_fGetAlgorithm());
			if (!pPostQuantumKey)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot generate the post-quantum key"));

			return pPostQuantumKey;
		}

		ERR_clear_error();
		EVP_PKEY *pKey = EVP_PKEY_new();
		if (!pKey)
			DMibErrorCryptography(fg_GetExceptionStr("Cannot allocate the key"));
		auto CleanupKey = g_OnScopeExit / [&]
			{
				EVP_PKEY_free(pKey);
			}
		;

		switch (_Options.m_KeySetting.f_GetTypeID())
		{
		case EPublicKeyType::mc_RSA:
			{
				ERR_clear_error();
				RSA *pRSA = RSA_generate_key(_Options.m_KeySetting.f_Get<EPublicKeyType::mc_RSA>().m_KeyLength, RSA_F4, nullptr, nullptr);
				if (!pRSA)
					DMibErrorCryptography(fg_GetExceptionStr("Error generating RSA key"));
				ERR_clear_error();
				if (!EVP_PKEY_assign_RSA(pKey, pRSA))
					DMibErrorCryptography(fg_GetExceptionStr("Error assigning RSA key"));
				pRSA = nullptr;
			}
			break;
		case EPublicKeyType::mc_EC_Secp256r1:
		case EPublicKeyType::mc_EC_Secp384r1:
		case EPublicKeyType::mc_EC_Secp521r1:
		case EPublicKeyType::mc_EC_X25519:
			{
				ERR_clear_error();
				EC_KEY *pECKey;

				int CurveName = NID_secp521r1;
				switch (_Options.m_KeySetting.f_GetTypeID())
				{
				case EPublicKeyType::mc_EC_Secp256r1: CurveName = NID_X9_62_prime256v1; break;
				case EPublicKeyType::mc_EC_Secp384r1: CurveName = NID_secp384r1; break;
				case EPublicKeyType::mc_EC_Secp521r1: CurveName = NID_secp521r1; break;
				case EPublicKeyType::mc_EC_X25519: CurveName = NID_X25519; break;
				default: DMibNeverGetHere; break;
				}

				ERR_clear_error();
				pECKey = EC_KEY_new_by_curve_name(CurveName);
				if (!pECKey)
					DMibErrorCryptography(fg_GetExceptionStr("Error creating elliptic curve key"));
				auto Cleanup = g_OnScopeExit / [&]
					{
						EC_KEY_free(pECKey);
					}
				;
				ERR_clear_error();
				if (EC_KEY_generate_key(pECKey) != 1)
					DMibErrorCryptography(fg_GetExceptionStr("Error generating elliptic curve key"));
				EC_KEY_set_asn1_flag(pECKey, OPENSSL_EC_NAMED_CURVE);
				ERR_clear_error();
				if (!EVP_PKEY_assign_EC_KEY(pKey, pECKey))
					DMibErrorCryptography(fg_GetExceptionStr("Error assigning elliptic curve key"));
				Cleanup.f_Clear();
			}
			break;
		default: DMibErrorCryptography("Invalid key type");
		}

		CleanupKey.f_Clear();

		return pKey;
	}

	X509 *fg_LoadCertificate(NContainer::CByteVector const &_CertificateData)
	{
		if (_CertificateData.f_IsEmpty())
			DMibErrorCryptography("Empty certificate data");

		ERR_clear_error();
		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_CertificateData.f_GetArray())), _CertificateData.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO buffer"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		X509 *pCertificate = PEM_read_bio_X509(pMemoryBio, nullptr, nullptr, nullptr);
		if (!pCertificate)
			DMibErrorCryptography(fg_GetExceptionStr("Error reading x509 certificate"));

		if (X509_get0_pubkey(pCertificate))
			return pCertificate;

		// BoringSSL can parse the certificate without decoding its public key. Retry with the SLH-DSA algorithms enabled.
		auto CleanupCertificate = g_OnScopeExit / [&]
			{
				X509_free(pCertificate);
			}
		;

		uint8 *pDer = nullptr;
		ERR_clear_error();
		int DerLen = i2d_X509(pCertificate, &pDer);
		if (DerLen <= 0)
			DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the X.509 certificate as DER"));
		auto CleanupDer = g_OnScopeExit / [&]
			{
				OPENSSL_free(pDer);
			}
		;

		ERR_clear_error();
		CRYPTO_BUFFER *pBuffer = CRYPTO_BUFFER_new(pDer, DerLen, nullptr);
		if (!pBuffer)
			DMibErrorCryptography(fg_GetExceptionStr("Cannot allocate the X.509 certificate buffer"));
		auto CleanupBuffer = g_OnScopeExit / [&]
			{
				CRYPTO_BUFFER_free(pBuffer);
			}
		;

		auto ExtraAlgorithms = fg_GetExtraKeyAlgorithms();
		ERR_clear_error();
		X509 *pParsedCertificate = X509_parse_with_algorithms(pBuffer, ExtraAlgorithms.f_GetArray(), ExtraAlgorithms.f_GetLen());
		if (!pParsedCertificate)
			DMibErrorCryptography(fg_GetExceptionStr("Cannot parse the X.509 certificate with the SLH-DSA decoder"));

		return pParsedCertificate;
	}

	X509_CRL *fg_LoadCrl(NContainer::CByteVector const &_CertificateData)
	{
		if (_CertificateData.f_IsEmpty())
			DMibErrorCryptography("Empty CRL data");

		ERR_clear_error();
		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_CertificateData.f_GetArray())), _CertificateData.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO buffer"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		X509_CRL *pCRL = PEM_read_bio_X509_CRL(pMemoryBio, nullptr, nullptr, nullptr);
		if (!pCRL)
			DMibErrorCryptography(fg_GetExceptionStr("Error reading x509 certificate"));

		return pCRL;
	}

	NContainer::CByteVector fg_ConvertX509ToBinary(X509 *_pCertificate)
	{
		if (!_pCertificate)
			DMibErrorCryptography("x509 certificate in nullptr");

		ERR_clear_error();
		BIO *pMemoryBio = BIO_new(BIO_s_mem());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Error creating BIO"));
		auto Cleanup = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		if (!PEM_write_bio_X509(pMemoryBio, _pCertificate))
			DMibErrorCryptography(fg_GetExceptionStr("Error writing certificate to BIO"));

		NContainer::CByteVector Return;
		Return.f_SetLen(BIO_number_written(pMemoryBio));
		ERR_clear_error();
		if (!BIO_read(pMemoryBio, Return.f_GetArray(), Return.f_GetLen()))
			DMibErrorCryptography(fg_GetExceptionStr("Error reading certificate from BIO"));
		return Return;
	}

	namespace
	{
		bool fg_IsValidDateTime(int _Years, int _Months, int _Days, int _Hours, int _Minutes, int _Seconds)
		{
			return fg_Clamp(_Months, 1, 12) == _Months
				&& fg_Clamp(_Days, 1, NTime::CTimeConvert::fs_GetDaysInMonth(_Years, _Months - 1)) == _Days
				&& fg_Clamp(_Hours, 0, 23) == _Hours
				&& fg_Clamp(_Minutes, 0, 59) == _Minutes
				&& fg_Clamp(_Seconds, 0, 59) == _Seconds
			;
		}
	}

	NTime::CTime fg_ConvertFromASN1Time(ASN1_TIME const *_pTime)
	{
		if (!_pTime)
			return NTime::CTime::fs_StartOfTime();

		if (_pTime->type == V_ASN1_UTCTIME)
		{
			if (_pTime->length < 10)
				return NTime::CTime::fs_StartOfTime();

			ch8 const *pData = (ch8 const *)_pTime->data;

			for (int iChar = 0; iChar < 10; ++iChar)
			{
				if (!NStr::fg_CharIsNumber(pData[iChar]))
					return NTime::CTime::fs_StartOfTime();
			}

			int Years = (pData[0] - '0') * 10 + (pData[1] - '0');
			if (Years < 50)
				Years += 100;
			Years += 1900;

			int Months = (pData[2] - '0') * 10 + (pData[3] - '0');
			int Days = (pData[4] - '0') * 10 + (pData[5] - '0');
			int Hours = (pData[6] - '0') * 10 + (pData[7] - '0');
			int Minutes = (pData[8] - '0') * 10 + (pData[9] - '0');
			int Seconds = 0;

			if (_pTime->length >= 12 && NStr::fg_CharIsNumber(pData[10]) && NStr::fg_CharIsNumber(pData[11]))
				Seconds = (pData[10] - '0') * 10 + (pData[11] - '0');

			if (!fg_IsValidDateTime(Years, Months, Days, Hours, Minutes, Seconds))
				return NTime::CTime::fs_StartOfTime();

			return NTime::CTimeConvert::fs_CreateTime(Years, Months, Days, Hours, Minutes, Seconds);
		}
		else if (_pTime->type == V_ASN1_GENERALIZEDTIME)
		{
			if (_pTime->length < 12)
				return NTime::CTime::fs_StartOfTime();

			ch8 const *pData = (ch8 const *)_pTime->data;

			for (int iChar = 0; iChar < 12; ++iChar)
			{
				if (!NStr::fg_CharIsNumber(pData[iChar]))
					return NTime::CTime::fs_StartOfTime();
			}

			int Years = (pData[0] - '0') * 1000 + (pData[1] - '0') * 100 + (pData[2] - '0') * 10 + (pData[3] - '0');
			int Months = (pData[4] - '0') * 10 + (pData[5] - '0');
			int Days = (pData[6] - '0') * 10 + (pData[7] - '0');
			int Hours = (pData[8] - '0') * 10 + (pData[9] - '0');
			int Minutes = (pData[10] - '0') * 10 + (pData[11] - '0');
			int Seconds = 0;

			if (_pTime->length >= 14 && NStr::fg_CharIsNumber(pData[12]) && NStr::fg_CharIsNumber(pData[13]))
				Seconds = (pData[12] - '0') * 10 + (pData[13] - '0');

			if (!fg_IsValidDateTime(Years, Months, Days, Hours, Minutes, Seconds))
				return NTime::CTime::fs_StartOfTime();

			return NTime::CTimeConvert::fs_CreateTime(Years, Months, Days, Hours, Minutes, Seconds);
		}

		return NTime::CTime::fs_StartOfTime();
	}

	NTime::CTime fg_GetX509ExpireTime(X509 *_pCertificate)
	{
		return fg_ConvertFromASN1Time(X509_get_notAfter(_pCertificate));
	}

	EVP_PKEY *fg_LoadPrivateKey(NContainer::CSecureByteVector const &_Data)
	{
		ERR_clear_error();

		BIO *pMemoryBio = BIO_new_mem_buf(const_cast<void *>(static_cast<void const *>(_Data.f_GetArray())), _Data.f_GetLen());
		if (!pMemoryBio)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to create BIO buffer"));
		auto Cleanup0 = g_OnScopeExit / [&]
			{
				BIO_free(pMemoryBio);
			}
		;

		ERR_clear_error();
		EVP_PKEY *pKey = PEM_read_bio_PrivateKey(pMemoryBio, nullptr, nullptr, nullptr);
		if (!pKey && BIO_reset(pMemoryBio) == 1)
		{
			char *pName = nullptr;
			char *pHeader = nullptr;
			uint8 *pDer = nullptr;
			long DerLen = 0;
			if (PEM_read_bio(pMemoryBio, &pName, &pHeader, &pDer, &DerLen))
			{
				auto CleanupPem = g_OnScopeExit / [&]
					{
						OPENSSL_free(pName);
						OPENSSL_free(pHeader);
						OPENSSL_free(pDer);
					}
				;

				auto ExtraAlgorithms = fg_GetExtraKeyAlgorithms();
				if (NStr::CStr(pName) == PEM_STRING_PKCS8INF)
					pKey = EVP_PKEY_from_private_key_info(pDer, DerLen, ExtraAlgorithms.f_GetArray(), ExtraAlgorithms.f_GetLen());
			}
		}
		if (!pKey)
			DMibErrorCryptography(fg_GetExceptionStr("Failed to read private key"));

		return pKey;
	}

	bool fg_KeyMatchesAllowedSetting(EVP_PKEY *_pKey, NContainer::TCVector<CPublicKeySetting> const &_Allowed)
	{
		int KeyType = EVP_PKEY_id(_pKey);

		int CurveNID = NID_undef;
		if (KeyType == EVP_PKEY_EC)
		{
			EC_KEY *pECKey = EVP_PKEY_get0_EC_KEY(_pKey);
			if (pECKey)
				CurveNID = EC_GROUP_get_curve_name(EC_KEY_get0_group(pECKey));
		}

		for (auto &Setting : _Allowed)
		{
			switch (Setting.f_GetTypeID())
			{
			case EPublicKeyType::mc_RSA:
				// The RSA entry's key length is a minimum, not an exact size
				if (KeyType == EVP_PKEY_RSA && uint32(EVP_PKEY_bits(_pKey)) >= Setting.f_Get<EPublicKeyType::mc_RSA>().m_KeyLength)
					return true;
				break;
			case EPublicKeyType::mc_EC_Secp256r1:
				if (KeyType == EVP_PKEY_EC && CurveNID == NID_X9_62_prime256v1)
					return true;
				break;
			case EPublicKeyType::mc_EC_Secp384r1:
				if (KeyType == EVP_PKEY_EC && CurveNID == NID_secp384r1)
					return true;
				break;
			case EPublicKeyType::mc_EC_Secp521r1:
				if (KeyType == EVP_PKEY_EC && CurveNID == NID_secp521r1)
					return true;
				break;
			case EPublicKeyType::mc_EC_X25519:
				if (KeyType == EVP_PKEY_X25519)
					return true;
				break;
			case EPublicKeyType::mc_MlDsa_44:
			case EPublicKeyType::mc_MlDsa_65:
			case EPublicKeyType::mc_MlDsa_87:
			case EPublicKeyType::mc_SlhDsa_Sha2_128s:
			case EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256:
			case EPublicKeyType::mc_SlhDsa_Shake_256f:
				if (KeyType == fg_FindPostQuantumAlgorithm(Setting.f_GetTypeID())->m_EVPType)
					return true;
				break;
			}
		}

		return false;
	}

	bool fg_DigestNIDMatchesAllowed(int _DigestNID, NContainer::TCVector<EDigestType> const &_Allowed)
	{
		if (_DigestNID == NID_undef)
			return false;

		for (auto Digest : _Allowed)
		{
			EVP_MD const *pDigest = fg_GetDigest(Digest);
			if (pDigest && EVP_MD_type(pDigest) == _DigestNID)
				return true;
		}

		return false;
	}

	// Returns the signature digest NID, or NID_undef if it cannot be determined.
	int fg_GetSignatureDigestNID(X509_ALGOR const *_pSignatureAlgorithm)
	{
		int SignatureNID = OBJ_obj2nid(_pSignatureAlgorithm->algorithm);

		if (SignatureNID == NID_rsassaPss)
		{
			// RSASSA-PSS names only "rsassaPss" in the signature OID; the actual hash lives in the
			// RSASSA-PSS-params (RFC 4055) carried as the algorithm parameter
			int ParameterType = 0;
			void const *pParameterValue = nullptr;
			X509_ALGOR_get0(nullptr, &ParameterType, &pParameterValue, _pSignatureAlgorithm);
			if (ParameterType != V_ASN1_SEQUENCE || !pParameterValue)
				return NID_undef;

			ASN1_STRING const *pParameters = (ASN1_STRING const *)pParameterValue;
			uint8 const *pData = ASN1_STRING_get0_data(pParameters);
			RSA_PSS_PARAMS *pPssParameters = d2i_RSA_PSS_PARAMS(nullptr, &pData, ASN1_STRING_length(pParameters));
			if (!pPssParameters)
				return NID_undef;
			auto Cleanup = g_OnScopeExit / [&]
				{
					RSA_PSS_PARAMS_free(pPssParameters);
				}
			;

			// An omitted hashAlgorithm means the RSASSA-PSS default, SHA-1 (RFC 4055)
			if (!pPssParameters->hashAlgorithm)
				return NID_sha1;

			return OBJ_obj2nid(pPssParameters->hashAlgorithm->algorithm);
		}

		int DigestNID = NID_undef;
		int KeyNID = NID_undef;
		OBJ_find_sigid_algs(SignatureNID, &DigestNID, &KeyNID);
		return DigestNID;
	}
}
