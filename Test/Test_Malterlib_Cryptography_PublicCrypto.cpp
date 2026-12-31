// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Core/Core>
#include <Mib/Network/SSL>
#include <Mib/Test/Exception>
#include <Mib/Cryptography/Certificate>
#include <Mib/Cryptography/SymmetricCrypto>
#include <Mib/Cryptography/BoringSSL>

using namespace NMib;
using namespace NMib::NStr;
using namespace NMib::NContainer;
using namespace NMib::NCryptography;

struct CPublicCrypto_Tests : public NMib::NTest::CTest
{
	void f_DoTests();
};

void CPublicCrypto_Tests::f_DoTests()
{
	DMibTestSuite("Public Key Signing and Verifying")
	{
		static char const *s_pText = "The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.";
		CSecureByteVector Message;
		NMemory::fg_MemCopy(Message.f_GetArray(fg_StrLen(s_pText)), s_pText, fg_StrLen(s_pText));
		CSecureByteVector Truncated(Message);
		Truncated.f_SetLen(Truncated.f_GetLen() - 1);

		for (EPublicKeyType KeyType = EPublicKeyType::mc_RSA; KeyType <= EPublicKeyType::mc_SlhDsa_Shake_256f; KeyType = EPublicKeyType(uint32(KeyType) + 1))
		{
			if (KeyType == EPublicKeyType::mc_EC_X25519) // X25519 is for key agreement.
				continue;

			DMibTestPath("KeySetting {}"_f << KeyType);

			CPublicKeySetting KeySettings;
			switch (KeyType)
			{
			case EPublicKeyType::mc_RSA: KeySettings = CPublicKeySettings_RSA{}; break;
			case EPublicKeyType::mc_EC_Secp256r1: KeySettings = CPublicKeySettings_EC_Secp256r1{}; break;
			case EPublicKeyType::mc_EC_Secp384r1: KeySettings = CPublicKeySettings_EC_Secp384r1{}; break;
			case EPublicKeyType::mc_EC_Secp521r1: KeySettings = CPublicKeySettings_EC_Secp521r1{}; break;
			case EPublicKeyType::mc_EC_X25519: KeySettings = CPublicKeySettings_EC_X25519{}; break;
			case EPublicKeyType::mc_MlDsa_44: KeySettings = CPublicKeySettings_MlDsa_44{}; break;
			case EPublicKeyType::mc_MlDsa_65: KeySettings = CPublicKeySettings_MlDsa_65{}; break;
			case EPublicKeyType::mc_MlDsa_87: KeySettings = CPublicKeySettings_MlDsa_87{}; break;
			case EPublicKeyType::mc_SlhDsa_Sha2_128s: KeySettings = CPublicKeySettings_SlhDsa_Sha2_128s{}; break;
			case EPublicKeyType::mc_SlhDsa_Sha2_128s_WithSha256: KeySettings = CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256{}; break;
			case EPublicKeyType::mc_SlhDsa_Shake_256f: KeySettings = CPublicKeySettings_SlhDsa_Shake_256f{}; break;
			}

			NContainer::CSecureByteVector PrivateKey;
			NContainer::CSecureByteVector PublicKey;
			CPublicCrypto::fs_GenerateKeys(PrivateKey, PublicKey, KeySettings);
			DMibExpect(uint32(CPublicCrypto::fs_PublicKeySettingsFromPrivateKey(PrivateKey).f_GetTypeID()), ==, uint32(KeyType));
			DMibExpect(CPublicCrypto::fs_GetPublicKeyFromPrivateKey(PrivateKey), ==, PublicKey);
			NContainer::CSecureByteVector Signature = CPublicCrypto::fs_SignMessage(Message, PrivateKey);
			DMibExpectTrue(CPublicCrypto::fs_VerifySignature(Message, PublicKey, Signature));

			// Different message - should not be verified
			DMibExpectFalse(CPublicCrypto::fs_VerifySignature(Truncated, PublicKey, Signature));

			// Tamper with signature - outcome differs depending on the key type. RSA fails verification, but EC throws and exception about a broken signature
			Signature[0] ^= 0x1;
			DMibExpectFalse(CPublicCrypto::fs_VerifySignature(Message, PublicKey, Signature));
		}
		{
			NContainer::CSecureByteVector PrivateKey;
			NContainer::CSecureByteVector PublicKey;
			CPublicCrypto::fs_GenerateKeys(PrivateKey, PublicKey);
			EDigestType DigestsTypes[] = {EDigestType_SHA512, EDigestType_SHA384, EDigestType_SHA256};
			for (auto DigestType : DigestsTypes)
			{
				DMibTestPath("DigestType {}"_f << DigestType);
				NContainer::CSecureByteVector Signature = CPublicCrypto::fs_SignMessage(Message, PrivateKey, DigestType);
				DMibExpectTrue(CPublicCrypto::fs_VerifySignature(Message, PublicKey, Signature, DigestType));
			}
		}
	};
	DMibTestSuite("Key Type Names")
	{
		// The names are stored in files and secrets
		struct CKeyName
		{
			CPublicKeySetting m_Setting;
			CStr m_Name;
		};

		CKeyName const Names[] =
			{
				{CPublicKeySettings_RSA(3072), "RSA-3072"}
				, {CPublicKeySettings_EC_Secp256r1{}, "secp256r1"}
				, {CPublicKeySettings_EC_Secp384r1{}, "secp384r1"}
				, {CPublicKeySettings_EC_Secp521r1{}, "secp521r1"}
				, {CPublicKeySettings_EC_X25519{}, "X25519"}
				, {CPublicKeySettings_MlDsa_44{}, "ML-DSA-44"}
				, {CPublicKeySettings_MlDsa_65{}, "ML-DSA-65"}
				, {CPublicKeySettings_MlDsa_87{}, "ML-DSA-87"}
				, {CPublicKeySettings_SlhDsa_Sha2_128s{}, "SLH-DSA-SHA2-128s"}
				, {CPublicKeySettings_SlhDsa_Sha2_128s_WithSha256{}, "SLH-DSA-SHA2-128s-with-SHA256"}
				, {CPublicKeySettings_SlhDsa_Shake_256f{}, "SLH-DSA-SHAKE-256f"}
			}
		;
		for (auto const &Name : Names)
		{
			DMibTestPath(Name.m_Name);
			DMibExpect(fg_PublicKeySettingToString(Name.m_Setting), ==, Name.m_Name);
			DMibExpectTrue(fg_PublicKeySettingFromString(Name.m_Name) == Name.m_Setting);
		}

		for (auto pName : {"", "RSA-", "RSA-0", "RSA-abc", "RSA-3072x", "secp521R1", "ML-DSA-88"})
		{
			DMibTestPath("Unknown '{}'"_f << pName);
			DMibExpectException(fg_PublicKeySettingFromString(pName), DMibErrorInstanceCryptography(CStr("Unknown public key type '{}'"_f << pName)));
		}
	};

	DMibTestSuite("Raw EC Signatures")
	{
		// R and S are fixed width in a raw signature (JWS ES256 and friends). A component with leading zero bytes, 1 in 256 for P-256 and about
		// every other for P-521, has to be padded with zeros. Each signature is converted to DER and verified.
		for (EPublicKeyType KeyType = EPublicKeyType::mc_EC_Secp256r1; KeyType <= EPublicKeyType::mc_EC_Secp521r1; KeyType = EPublicKeyType(uint32(KeyType) + 1))
		{
			DMibTestPath("KeySetting {}"_f << KeyType);

			CPublicKeySetting KeySettings;
			umint ComponentSize = 0;
			switch (KeyType)
			{
			case EPublicKeyType::mc_EC_Secp256r1:
				KeySettings = CPublicKeySettings_EC_Secp256r1{};
				ComponentSize = 32;
				break;
			case EPublicKeyType::mc_EC_Secp384r1:
				KeySettings = CPublicKeySettings_EC_Secp384r1{};
				ComponentSize = 48;
				break;
			case EPublicKeyType::mc_EC_Secp521r1:
				KeySettings = CPublicKeySettings_EC_Secp521r1{};
				ComponentSize = 66;
				break;
			default: break;
			}

			NContainer::CSecureByteVector PrivateKey;
			NContainer::CSecureByteVector PublicKey;
			CPublicCrypto::fs_GenerateKeys(PrivateKey, PublicKey, KeySettings);

			umint nFailed = 0;
			umint nWrongLength = 0;
			for (umint iMessage = 0; iMessage < 1000; ++iMessage)
			{
				CStr Text = "Message {}"_f << iMessage;
				CSecureByteVector Message;
				NMemory::fg_MemCopy(Message.f_GetArray(Text.f_GetLen()), Text.f_GetStr(), Text.f_GetLen());

				CSecureByteVector RawSignature = CPublicCrypto::fs_SignMessageRawSignature(Message, PrivateKey);
				if (RawSignature.f_GetLen() != ComponentSize * 2)
				{
					++nWrongLength;
					continue;
				}

				ECDSA_SIG *pSignature = ECDSA_SIG_new();
				ECDSA_SIG_set0(pSignature, BN_bin2bn(RawSignature.f_GetArray(), ComponentSize, nullptr), BN_bin2bn(RawSignature.f_GetArray() + ComponentSize, ComponentSize, nullptr));
				uint8 *pDer = nullptr;
				size_t DerLength = 0;
				ECDSA_SIG_to_bytes(&pDer, &DerLength, pSignature);
				CSecureByteVector DerSignature;
				NMemory::fg_MemCopy(DerSignature.f_GetArray(DerLength), pDer, DerLength);
				OPENSSL_free(pDer);
				ECDSA_SIG_free(pSignature);

				if (!CPublicCrypto::fs_VerifySignature(Message, PublicKey, DerSignature))
					++nFailed;
			}

			DMibExpect(nWrongLength, ==, 0);
			DMibExpect(nFailed, ==, 0);
		}
	};

	DMibTestSuite("RSA public key from parameters round-trip")
	{
		static char const *s_pText = "header.payload";
		CSecureByteVector Message;
		NMemory::fg_MemCopy(Message.f_GetArray(fg_StrLen(s_pText)), s_pText, fg_StrLen(s_pText));

		NContainer::CSecureByteVector PrivateKey;
		NContainer::CSecureByteVector PublicKey;
		CPublicCrypto::fs_GenerateKeys(PrivateKey, PublicKey, CPublicKeySettings_RSA{});

		CPublicCrypto::CPublicKeyParameters Parameters = CPublicCrypto::fs_GetPublicKeyParameters(PublicKey);
		DMibExpectTrue(Parameters.f_IsOfType<CPublicCrypto::CPublicKeyParameters_RSA>());

		NContainer::CSecureByteVector RebuiltPublicKey = CPublicCrypto::fs_GetPublicKeyDataFromParameters(Parameters);

		NContainer::CSecureByteVector Signature = CPublicCrypto::fs_SignMessage(Message, PrivateKey, EDigestType_SHA256);
		DMibExpectTrue(CPublicCrypto::fs_VerifySignature(Message, RebuiltPublicKey, Signature, EDigestType_SHA256));

		Signature[0] ^= 0x1;
		DMibExpectFalse(CPublicCrypto::fs_VerifySignature(Message, RebuiltPublicKey, Signature, EDigestType_SHA256));
	};

	DMibTestSuite("RSA public key from invalid parameters")
	{
		NContainer::CSecureByteVector PrivateKey;
		NContainer::CSecureByteVector PublicKey;
		CPublicCrypto::fs_GenerateKeys(PrivateKey, PublicKey, CPublicKeySettings_RSA{});

		auto ValidParameters = CPublicCrypto::fs_GetPublicKeyParameters(PublicKey).f_GetAsType<CPublicCrypto::CPublicKeyParameters_RSA>();

		{
			DMibTestPath("Empty modulus");
			CPublicCrypto::CPublicKeyParameters_RSA Parameters = ValidParameters;
			Parameters.m_Modulus.f_Clear();
			DMibExpectExceptionType(CPublicCrypto::fs_GetPublicKeyDataFromParameters(Parameters), CExceptionCryptography);
		}

		{
			DMibTestPath("Even exponent");
			CPublicCrypto::CPublicKeyParameters_RSA Parameters = ValidParameters;
			Parameters.m_Exponent.f_Clear();
			Parameters.m_Exponent.f_Insert(uint8(0x01));
			Parameters.m_Exponent.f_Insert(uint8(0x00));
			Parameters.m_Exponent.f_Insert(uint8(0x00));
			DMibExpectExceptionType(CPublicCrypto::fs_GetPublicKeyDataFromParameters(Parameters), CExceptionCryptography);
		}
	};
}

DMibTestRegister(CPublicCrypto_Tests, Malterlib::Cryptography);
