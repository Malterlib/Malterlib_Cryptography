// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Cryptography_Timestamp.h"
#include "Malterlib_Cryptography_BoringSSL.h"
#include "Malterlib_Cryptography_Certificate.h"
#include "Malterlib_Cryptography_Exception.h"

#include <openssl/asn1.h>
#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/obj.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <limits>

using namespace NMib;
using namespace NMib::NCryptography;
using namespace NMib::NCryptography::NBoringSSL;
using namespace NMib::NStr;

namespace
{
	constexpr char const *gc_pOid_Pkcs9ContentType = "1.2.840.113549.1.9.3";
	constexpr char const *gc_pOid_Pkcs9MessageDigest = "1.2.840.113549.1.9.4";
	constexpr char const *gc_pOid_SigningCertificate = "1.2.840.113549.1.9.16.2.12";
	constexpr char const *gc_pOid_SigningCertificateV2 = "1.2.840.113549.1.9.16.2.47";
	constexpr char const *gc_pOid_TSTInfo = "1.2.840.113549.1.9.16.1.4";

#ifdef NID_pkcs9_contentType
	constexpr int gc_NidPkcs9ContentType = NID_pkcs9_contentType;
#else
	constexpr int gc_NidPkcs9ContentType = NID_undef;
#endif

#ifdef NID_pkcs9_messageDigest
	constexpr int gc_NidPkcs9MessageDigest = NID_pkcs9_messageDigest;
#else
	constexpr int gc_NidPkcs9MessageDigest = NID_undef;
#endif

#ifdef NID_id_smime_aa_signingCertificate
	constexpr int gc_NidSigningCertificate = NID_id_smime_aa_signingCertificate;
#else
	constexpr int gc_NidSigningCertificate = NID_undef;
#endif

#ifdef NID_id_smime_aa_signingCertificateV2
	constexpr int gc_NidSigningCertificateV2 = NID_id_smime_aa_signingCertificateV2;
#else
	constexpr int gc_NidSigningCertificateV2 = NID_undef;
#endif

#ifdef NID_id_smime_ct_TSTInfo
	constexpr int gc_NidTstInfo = NID_id_smime_ct_TSTInfo;
#else
	constexpr int gc_NidTstInfo = NID_undef;
#endif

	EDigestType fg_NIDToDigestType(int _nNID)
	{
		switch (_nNID)
		{
		case NID_md5: return EDigestType_MD5;
		case NID_sha1: return EDigestType_SHA1;
		case NID_sha256: return EDigestType_SHA256;
		case NID_sha384: return EDigestType_SHA384;
		case NID_sha512: return EDigestType_SHA512;
		default: return EDigestType_None;
		}
	}

	struct CParsedGeneralizedTime
	{
		NStr::CStr m_Raw;
		NTime::CTime m_Time;
	};

	bool fg_IsValidDateTimeComponents(int _Year, int _Month, int _Day, int _Hour, int _Minute, int _Second)
	{
		if (_Month < 1 || _Month > 12)
			return false;
		if (_Day < 1)
			return false;
		if (_Hour < 0 || _Hour > 23)
			return false;
		if (_Minute < 0 || _Minute > 59)
			return false;
		if (_Second < 0 || _Second > 59)
			return false;

		aint DaysInMonth = NTime::CTimeConvert::fs_GetDaysInMonth(_Year, _Month - 1);
		return _Day <= DaysInMonth;
	}

	CParsedGeneralizedTime fg_ParseGeneralizedTime(CBS *_pCBS)
	{
		CBS TimeValue;
		if (!CBS_get_asn1(_pCBS, &TimeValue, CBS_ASN1_GENERALIZEDTIME))
			DMibErrorCryptography("Missing or malformed GeneralizedTime in the timestamp");

		if (CBS_len(&TimeValue) < 15)
			DMibErrorCryptography("GeneralizedTime needs a date, time through seconds and UTC suffix");

		ch8 const *pData = reinterpret_cast<ch8 const *>(CBS_data(&TimeValue));
		size_t nLen = CBS_len(&TimeValue);

		if (pData[nLen - 1] != 'Z')
			DMibErrorCryptography("GeneralizedTime must end in 'Z' for UTC");

		auto fParseComponent = [&](size_t _Offset, size_t _Count) -> int
			{
				int Value = 0;
				for (size_t iDigit = 0; iDigit < _Count; ++iDigit)
				{
					ch8 Ch = pData[_Offset + iDigit];
					if (Ch < '0' || Ch > '9')
						DMibErrorCryptography("Expected a digit in the GeneralizedTime date or time");
					Value = Value * 10 + (Ch - '0');
				}
				return Value;
			}
		;

		int Year = fParseComponent(0, 4);
		int Month = fParseComponent(4, 2);
		int Day = fParseComponent(6, 2);
		int Hour = fParseComponent(8, 2);
		int Minute = fParseComponent(10, 2);
		int Second = fParseComponent(12, 2);

		fp64 Fraction = 0.0;
		if (nLen > 15)
		{
			if (pData[14] != '.')
				DMibErrorCryptography("Expected '.' before fractional seconds in GeneralizedTime");

			size_t FractionDigits = (nLen - 1) - 15;
			if (FractionDigits == 0)
				DMibErrorCryptography("Expected digits after '.' in GeneralizedTime");

			fp64 Divisor = 10.0;
			for (size_t iDigit = 0; iDigit < FractionDigits; ++iDigit)
			{
				ch8 Ch = pData[15 + iDigit];
				if (Ch < '0' || Ch > '9')
					DMibErrorCryptography("Expected a digit in the GeneralizedTime fraction");

				// Check every digit, but limit precision so rounding cannot carry into the next second.
				if (iDigit < 15)
				{
					Fraction += fp64(Ch - '0') / Divisor;
					Divisor *= 10.0;
				}
			}
		}

		if (!fg_IsValidDateTimeComponents(Year, Month, Day, Hour, Minute, Second))
			DMibErrorCryptography("Invalid date or time in GeneralizedTime");

		NTime::CTime ParsedTime = NTime::CTimeConvert::fs_CreateTime(Year, Month, Day, Hour, Minute, Second, Fraction);
		if (!ParsedTime.f_IsValid())
			DMibErrorCryptography("Cannot represent GeneralizedTime as a UTC time");

		CParsedGeneralizedTime Result;
		Result.m_Raw = NStr::CStr(pData, nLen);
		Result.m_Time = ParsedTime;
		return Result;
	}

	uint64 fg_ParseImplicitUnsignedInteger(CBS *_pCBS, int _nTag, uint64 _nMaxValue, char const *_pFieldName)
	{
		CBS Element;
		if (!CBS_get_asn1(_pCBS, &Element, CBS_ASN1_CONTEXT_SPECIFIC | _nTag))
			DMibErrorCryptography("Cannot read timestamp field {}"_f << _pFieldName);

		if (!CBS_is_unsigned_asn1_integer(&Element))
			DMibErrorCryptography("Expected an unsigned integer for {}"_f << _pFieldName);

		size_t nLen = CBS_len(&Element);
		if (nLen == 0)
			DMibErrorCryptography("Empty integer in {}"_f << _pFieldName);
		if (nLen > sizeof(uint64))
			DMibErrorCryptography("The encoded integer in {} exceeds eight bytes"_f << _pFieldName);

		uint64 Value = 0;
		unsigned char const *pData = CBS_data(&Element);
		for (size_t iByte = 0; iByte < nLen; ++iByte)
		{
			Value = (Value << 8) | pData[iByte];
			if (_nMaxValue != 0 && Value > _nMaxValue)
				DMibErrorCryptography("The value of {} exceeds the permitted maximum"_f << _pFieldName);
		}
		return Value;
	}

	NContainer::CByteVector fg_CreateDigest(EVP_MD const *_pDigest, unsigned char const *_pData, size_t _nLen)
	{
		if (!_pDigest)
			DMibErrorCryptography("Unsupported timestamp digest algorithm");

		int nExpectedLen = EVP_MD_size(_pDigest);
		if (nExpectedLen <= 0)
			DMibErrorCryptography("The timestamp digest has no valid output length");

		NContainer::CByteVector Digest;
		Digest.f_SetLen(nExpectedLen);

		unsigned int nDigestLen = 0;
		if (EVP_Digest(_pData, _nLen, Digest.f_GetArray(), &nDigestLen, _pDigest, nullptr) != 1)
			DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot compute the timestamp digest"));

		Digest.f_SetLen(nDigestLen);
		return Digest;
	}

	NContainer::CByteVector fg_CreateDigest(EVP_MD const *_pDigest, CBS const &_Data)
	{
		return fg_CreateDigest(_pDigest, reinterpret_cast<unsigned char const *>(CBS_data(&_Data)), CBS_len(&_Data));
	}

	void fg_VerifyIssuerAndSerial(CBS const &_IssuerAndSerial, X509 *_pSignerCert, char const *_pContext)
	{
		CBS IssuerAndSerial = _IssuerAndSerial;

		CBS IssuerAndSerialContent;
		if (!CBS_get_asn1(&IssuerAndSerial, &IssuerAndSerialContent, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read issuerAndSerialNumber in {}"_f << _pContext);
		if (CBS_len(&IssuerAndSerial) != 0)
			DMibErrorCryptography("Trailing data after issuerAndSerialNumber in {}"_f << _pContext);

		CBS Inner = IssuerAndSerialContent;

		CBS IssuerElement;
		if (!CBS_get_asn1_element(&Inner, &IssuerElement, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read the issuer in {}"_f << _pContext);

		unsigned char const *pIssuerData = CBS_data(&IssuerElement);
		X509_NAME *pIssuerName = d2i_X509_NAME(nullptr, &pIssuerData, CBS_len(&IssuerElement));
		if (!pIssuerName)
			DMibErrorCryptography("Cannot decode the issuer name in {}"_f << _pContext);

		auto CleanupIssuer = g_OnScopeExit / [&]
			{
				X509_NAME_free(pIssuerName);
			}
		;

		if (X509_NAME_cmp(pIssuerName, X509_get_issuer_name(_pSignerCert)) != 0)
			DMibErrorCryptography("Could not match the issuer in {} to the signer certificate"_f << _pContext);

		CBS SerialElement;
		if (!CBS_get_asn1_element(&Inner, &SerialElement, CBS_ASN1_INTEGER))
			DMibErrorCryptography("Cannot read the serial number in {}"_f << _pContext);
		if (CBS_len(&Inner) != 0)
			DMibErrorCryptography("Trailing data after the serial number in {}"_f << _pContext);

		unsigned char const *pSerialData = CBS_data(&SerialElement);
		ASN1_INTEGER *pSerial = d2i_ASN1_INTEGER(nullptr, &pSerialData, CBS_len(&SerialElement));
		if (!pSerial)
			DMibErrorCryptography("Cannot decode the serial number in {}"_f << _pContext);

		auto CleanupSerial = g_OnScopeExit / [&]
			{
				ASN1_INTEGER_free(pSerial);
			}
		;

		if (ASN1_INTEGER_cmp(pSerial, X509_get0_serialNumber(_pSignerCert)) != 0)
			DMibErrorCryptography("The serial number in {} differs from the signer certificate serial number"_f << _pContext);
	}

	bool fg_SignerSidMatchesCert_IssuerAndSerial(CBS const &_SidElement, X509 *_pCert)
	{
		CBS IssuerAndSerial = _SidElement;

		CBS IssuerAndSerialContent;
		if (!CBS_get_asn1(&IssuerAndSerial, &IssuerAndSerialContent, CBS_ASN1_SEQUENCE))
			return false;
		if (CBS_len(&IssuerAndSerial) != 0)
			return false;

		CBS Inner = IssuerAndSerialContent;

		CBS IssuerElement;
		if (!CBS_get_asn1_element(&Inner, &IssuerElement, CBS_ASN1_SEQUENCE))
			return false;

		unsigned char const *pIssuerData = CBS_data(&IssuerElement);
		X509_NAME *pIssuerName = d2i_X509_NAME(nullptr, &pIssuerData, CBS_len(&IssuerElement));
		if (!pIssuerName)
			return false;

		auto CleanupIssuer = g_OnScopeExit / [&]
			{
				X509_NAME_free(pIssuerName);
			}
		;

		if (X509_NAME_cmp(pIssuerName, X509_get_issuer_name(_pCert)) != 0)
			return false;

		CBS SerialElement;
		if (!CBS_get_asn1_element(&Inner, &SerialElement, CBS_ASN1_INTEGER))
			return false;
		if (CBS_len(&Inner) != 0)
			return false;

		unsigned char const *pSerialData = CBS_data(&SerialElement);
		ASN1_INTEGER *pSerial = d2i_ASN1_INTEGER(nullptr, &pSerialData, CBS_len(&SerialElement));
		if (!pSerial)
			return false;

		auto CleanupSerial = g_OnScopeExit / [&]
			{
				ASN1_INTEGER_free(pSerial);
			}
		;

		return ASN1_INTEGER_cmp(pSerial, X509_get0_serialNumber(_pCert)) == 0;
	}

	bool fg_SignerSidMatchesCert_SubjectKeyIdentifier(NContainer::CByteVector const &_SignerSubjectKeyIdentifier, X509 *_pCert)
	{
		if (_SignerSubjectKeyIdentifier.f_IsEmpty())
			return false;

#if defined(NID_subject_key_identifier)
		ASN1_OCTET_STRING *pSubjectKeyIdentifier = static_cast<ASN1_OCTET_STRING *>(X509_get_ext_d2i(_pCert, NID_subject_key_identifier, nullptr, nullptr));
#else
		ASN1_OCTET_STRING *pSubjectKeyIdentifier = nullptr;
#endif
		if (!pSubjectKeyIdentifier)
			return false;

		auto CleanupSubjectKeyIdentifier = g_OnScopeExit / [&]
			{
				ASN1_OCTET_STRING_free(pSubjectKeyIdentifier);
			}
		;

		return _SignerSubjectKeyIdentifier.f_GetLen() == static_cast<size_t>(pSubjectKeyIdentifier->length)
			&& memcmp(_SignerSubjectKeyIdentifier.f_GetArray(), pSubjectKeyIdentifier->data, pSubjectKeyIdentifier->length) == 0
		;
	}

	struct COidMatcher
	{
		COidMatcher(int _ActualNid, ASN1_OBJECT *_pObject);

		bool f_Equals(int _ExpectedNid, char const *_pExpectedOid);
		ch8 const *f_GetOidString();

	private:
		void fp_EnsureOidString();

		int mp_ActualNid = NID_undef;
		ASN1_OBJECT *mp_pObject = nullptr;
		NStr::CStr mp_OidString;
		bool mp_bHasOidString = false;
	};

	COidMatcher::COidMatcher(int _ActualNid, ASN1_OBJECT *_pObject)
		: mp_ActualNid(_ActualNid)
		, mp_pObject(_pObject)
	{
	}

	bool COidMatcher::f_Equals(int _ExpectedNid, char const *_pExpectedOid)
	{
		if (_ExpectedNid != NID_undef && mp_ActualNid == _ExpectedNid)
			return true;
		if (!_pExpectedOid)
			return false;
		fp_EnsureOidString();
		return mp_OidString == _pExpectedOid;
	}

	ch8 const *COidMatcher::f_GetOidString()
	{
		fp_EnsureOidString();
		return mp_OidString.f_GetStr();
	}

	void COidMatcher::fp_EnsureOidString()
	{
		if (mp_bHasOidString)
			return;
		ch8 Buffer[128];
		int nLen = OBJ_obj2txt(Buffer, sizeof(Buffer), mp_pObject, 1);
		if (nLen <= 0 || nLen >= int(sizeof(Buffer))) // OBJ_obj2txt reports the full length even on truncation.
			DMibErrorCryptography("Cannot represent the timestamp OID as text");
		mp_OidString = NStr::CStr(Buffer, nLen);
		mp_bHasOidString = true;
	}
}

namespace NMib::NCryptography
{
	bool CTimestampVerificationOptions::f_HasNonce() const
	{
		return !m_ExpectedNonce.f_IsEmpty();
	}

	bool CTimestampVerificationOptions::f_HasPolicy() const
	{
		return !m_ExpectedPolicy.f_IsEmpty();
	}

	bool CTimestampVerificationOptions::f_HasMinimumTime() const
	{
		return m_MinimumGenTime.f_IsValid();
	}

	bool CTimestampVerificationOptions::f_HasMaximumTime() const
	{
		return m_MaximumGenTime.f_IsValid();
	}

	bool CTimestampVerificationOptions::f_HasAccuracyLimit() const
	{
		return m_MaxAccuracy.f_IsValid();
	}

	// Returns unverified TSTInfo. Use fg_VerifyTimestamp before relying on its contents.
	CTimestampInfo fg_ParseTimestampToken(NContainer::CByteVector const &_TimestampToken)
	{
		unsigned char const *pData = _TimestampToken.f_GetArray();
		PKCS7 *pPKCS7 = d2i_PKCS7(nullptr, &pData, _TimestampToken.f_GetLen());
		if (!pPKCS7)
			DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot decode the PKCS#7 timestamp token"));
		auto CleanupPKCS7 = g_OnScopeExit / [&]
			{
				PKCS7_free(pPKCS7);
			}
		;

		if (pData != _TimestampToken.f_GetArray() + _TimestampToken.f_GetLen())
			DMibErrorCryptography("Unexpected data after the timestamp token");

		if (!PKCS7_type_is_signed(pPKCS7))
			DMibErrorCryptography("Expected PKCS#7 SignedData in the timestamp token");

		CBS Pkcs7CBS;
		CBS_init(&Pkcs7CBS, pPKCS7->ber_bytes, pPKCS7->ber_len);

		CBS ContentInfo, ContentType, Content;
		if (!CBS_get_asn1(&Pkcs7CBS, &ContentInfo, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read PKCS#7 ContentInfo SEQUENCE");

		if (!CBS_get_asn1(&ContentInfo, &ContentType, CBS_ASN1_OBJECT))
			DMibErrorCryptography("Cannot read PKCS#7 contentType");

		if (!CBS_get_asn1(&ContentInfo, &Content, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
			DMibErrorCryptography("Cannot read PKCS#7 explicit content");

		CBS SignedData;
		if (!CBS_get_asn1(&Content, &SignedData, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Expected a SignedData sequence in the timestamp token");

		CBS Version;
		if (!CBS_get_asn1(&SignedData, &Version, CBS_ASN1_INTEGER))
			DMibErrorCryptography("Cannot read the SignedData version");

		CBS DigestAlgorithms;
		if (!CBS_get_asn1(&SignedData, &DigestAlgorithms, CBS_ASN1_SET))
			DMibErrorCryptography("Expected a digestAlgorithms set in SignedData");

		CBS EncapContentInfo, EncapContentType;
		if (!CBS_get_asn1(&SignedData, &EncapContentInfo, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read encapContentInfo in SignedData");

		if (!CBS_get_asn1(&EncapContentInfo, &EncapContentType, CBS_ASN1_OBJECT))
			DMibErrorCryptography("Cannot read the encapsulated content type");

		if (OBJ_cbs2nid(&EncapContentType) != gc_NidTstInfo)
			DMibErrorCryptography("Expected TSTInfo as the timestamp token content");

		CBS TstInfoTagged;
		if (!CBS_get_asn1(&EncapContentInfo, &TstInfoTagged, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
			DMibErrorCryptography("Missing or malformed TSTInfo wrapper");

		CBS TstInfoOctetString;
		if (!CBS_get_asn1(&TstInfoTagged, &TstInfoOctetString, CBS_ASN1_OCTETSTRING))
			DMibErrorCryptography("Expected an octet string containing TSTInfo");

		CBS TstInfo;
		if (!CBS_get_asn1(&TstInfoOctetString, &TstInfo, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Expected a TSTInfo sequence");

		CTimestampInfo Info;

		uint64_t nVersion = 0;
		if (!CBS_get_asn1_uint64(&TstInfo, &nVersion))
			DMibErrorCryptography("Cannot read the TSTInfo version");
		if (nVersion != 1)
			DMibErrorCryptography("Only TSTInfo version 1 is supported");
		Info.m_Version = (int32)nVersion;

		CBS PolicyOIDElement;
		if (!CBS_get_asn1_element(&TstInfo, &PolicyOIDElement, CBS_ASN1_OBJECT))
			DMibErrorCryptography("Cannot read the TSTInfo policy OID");
		unsigned char const *pPolicyData = CBS_data(&PolicyOIDElement);
		ASN1_OBJECT *pPolicyObj = d2i_ASN1_OBJECT(nullptr, &pPolicyData, CBS_len(&PolicyOIDElement));
		if (pPolicyObj)
		{
			char PolicyBuffer[256];
			int nPolicyLen = OBJ_obj2txt(PolicyBuffer, sizeof(PolicyBuffer), pPolicyObj, 1);
			ASN1_OBJECT_free(pPolicyObj);
			if (nPolicyLen <= 0 || nPolicyLen >= int(sizeof(PolicyBuffer)))
				DMibErrorCryptography("Cannot represent the TSTInfo policy OID as text");

			Info.m_Policy = PolicyBuffer;
		}

		CBS MessageImprint;
		if (!CBS_get_asn1(&TstInfo, &MessageImprint, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read the message imprint in TSTInfo");

		CBS HashAlgorithm;
		if (!CBS_get_asn1(&MessageImprint, &HashAlgorithm, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read the message imprint algorithm");

		CBS HashAlgOIDElement;
		if (!CBS_get_asn1_element(&HashAlgorithm, &HashAlgOIDElement, CBS_ASN1_OBJECT))
			DMibErrorCryptography("Expected an OID for the message imprint algorithm");

		unsigned char const *pOIDData = CBS_data(&HashAlgOIDElement);
		ASN1_OBJECT *pHashAlgObj = d2i_ASN1_OBJECT(nullptr, &pOIDData, CBS_len(&HashAlgOIDElement));
		if (pHashAlgObj)
		{
			int nNID = OBJ_obj2nid(pHashAlgObj);
			Info.m_MessageImprintAlgorithm = fg_NIDToDigestType(nNID);
			ASN1_OBJECT_free(pHashAlgObj);
		}
		else
			DMibErrorCryptography("Cannot decode the message imprint algorithm OID");

		if (Info.m_MessageImprintAlgorithm == EDigestType_None)
			DMibErrorCryptography("Unsupported message imprint algorithm");

		if (Info.m_MessageImprintAlgorithm == EDigestType_MD5 || Info.m_MessageImprintAlgorithm == EDigestType_SHA1)
			DMibErrorCryptography("The timestamp message imprint uses MD5 or SHA-1");

		CBS HashedMessage;
		if (!CBS_get_asn1(&MessageImprint, &HashedMessage, CBS_ASN1_OCTETSTRING))
			DMibErrorCryptography("Cannot read the hashedMessage bytes in the message imprint");
		Info.m_MessageImprint = NContainer::CByteVector(CBS_data(&HashedMessage), CBS_len(&HashedMessage));

		CBS SerialNumber;
		if (!CBS_get_asn1(&TstInfo, &SerialNumber, CBS_ASN1_INTEGER))
			DMibErrorCryptography("Cannot read the timestamp serial number");
		Info.m_SerialNumber = NContainer::CByteVector(CBS_data(&SerialNumber), CBS_len(&SerialNumber));

		CParsedGeneralizedTime ParsedGenTime = fg_ParseGeneralizedTime(&TstInfo);
		Info.m_GenTime = ParsedGenTime.m_Raw;
		Info.m_GenTimeUtc = ParsedGenTime.m_Time;

		if (CBS_len(&TstInfo) > 0 && CBS_peek_asn1_tag(&TstInfo, CBS_ASN1_SEQUENCE))
		{
			CBS Accuracy;
			if (!CBS_get_asn1(&TstInfo, &Accuracy, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography("Cannot read the accuracy in TSTInfo");

			int64 AccuracySeconds = 0;
			uint64 AccuracyMicros = 0;

			if (CBS_len(&Accuracy) > 0 && CBS_peek_asn1_tag(&Accuracy, CBS_ASN1_INTEGER))
			{
				uint64_t SecondsValue = 0;
				if (!CBS_get_asn1_uint64(&Accuracy, &SecondsValue))
					DMibErrorCryptography("Cannot read the seconds component of the timestamp accuracy");
				if (SecondsValue > uint64(TCLimitsInt<int32>::mc_Max))
					DMibErrorCryptography("The seconds in timestamp accuracy exceed the signed 32-bit limit");
				AccuracySeconds = int64(SecondsValue);
			}

			if (CBS_len(&Accuracy) > 0 && CBS_peek_asn1_tag(&Accuracy, CBS_ASN1_CONTEXT_SPECIFIC | 0))
			{
				uint64 Millis = fg_ParseImplicitUnsignedInteger(&Accuracy, 0, 999, "accuracy.millis");
				AccuracyMicros += Millis * 1000;
			}

			if (CBS_len(&Accuracy) > 0 && CBS_peek_asn1_tag(&Accuracy, CBS_ASN1_CONTEXT_SPECIFIC | 1))
			{
				uint64 Micros = fg_ParseImplicitUnsignedInteger(&Accuracy, 1, 999, "accuracy.micros");
				AccuracyMicros += Micros;
			}

			if (CBS_len(&Accuracy) != 0)
				DMibErrorCryptography("Unexpected data after the timestamp accuracy components");

			Info.m_bHasAccuracy = true;
			Info.m_Accuracy = NTime::CTimeSpanConvert::fs_CreateSpanFromSeconds(AccuracySeconds, fp64(AccuracyMicros) / 1000000.0);
		}

		if (CBS_len(&TstInfo) > 0 && CBS_peek_asn1_tag(&TstInfo, CBS_ASN1_BOOLEAN))
		{
			CBS Ordering;
			if (CBS_get_asn1(&TstInfo, &Ordering, CBS_ASN1_BOOLEAN))
			{
				if (CBS_len(&Ordering) == 1)
					Info.m_bOrdering = (CBS_data (&Ordering)[0] != 0);
			}
		}

		if (CBS_len(&TstInfo) > 0 && CBS_peek_asn1_tag(&TstInfo, CBS_ASN1_INTEGER))
		{
			CBS Nonce;
			if (CBS_get_asn1(&TstInfo, &Nonce, CBS_ASN1_INTEGER))
				Info.m_Nonce = NContainer::CByteVector(CBS_data(&Nonce), CBS_len(&Nonce));
		}

		return Info;
	}

	// Pass the information parsed from this token. Its generation time determines when the signer chain is checked.
	// Returns true or throws. The caller still has to check the imprint and any policy constraints.
	bool fg_VerifyTimestampSignature(NContainer::CByteVector const &_TimestampToken, CTimestampInfo const &_TimestampInfo, CTimestampVerificationOptions const &_Options)
	{
		unsigned char const *pData = _TimestampToken.f_GetArray();
		PKCS7 *pPKCS7 = d2i_PKCS7(nullptr, &pData, _TimestampToken.f_GetLen());
		if (!pPKCS7)
			DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot decode the PKCS#7 timestamp token"));
		auto CleanupPKCS7 = g_OnScopeExit / [&]
			{
				PKCS7_free(pPKCS7);
			}
		;

		if (pData != _TimestampToken.f_GetArray() + _TimestampToken.f_GetLen())
			DMibErrorCryptography("Unexpected data after the timestamp token");

		if (!PKCS7_type_is_signed(pPKCS7))
			DMibErrorCryptography("Expected PKCS#7 SignedData in the timestamp token");

		STACK_OF(X509) * pCerts = sk_X509_new_null();
		if (!pCerts)
			DMibErrorCryptography("Cannot allocate the timestamp certificate list");
		auto CleanupCerts = g_OnScopeExit / [&]
			{
				sk_X509_pop_free(pCerts, X509_free);
			}
		;

		if (pPKCS7->d.sign && pPKCS7->d.sign->cert)
		{
			for (int iCertificate = 0; iCertificate < sk_X509_num(pPKCS7->d.sign->cert); ++iCertificate)
			{
				X509 *pCert = sk_X509_value(pPKCS7->d.sign->cert, iCertificate);
				if (!pCert)
					continue;
				X509 *pDup = X509_dup(pCert);
				if (!pDup)
					DMibErrorCryptography("Cannot copy a certificate from the timestamp token");
				sk_X509_push(pCerts, pDup);
			}
		}

		if (sk_X509_num(pCerts) == 0)
			DMibErrorCryptography("The timestamp token contains no certificates");

		CBS Pkcs7SignerSidCBS;
		CBS_init(&Pkcs7SignerSidCBS, pPKCS7->ber_bytes, pPKCS7->ber_len);

		CBS SidContentInfo, SidContentType, SidContent;
		if
		(
			!CBS_get_asn1(&Pkcs7SignerSidCBS, &SidContentInfo, CBS_ASN1_SEQUENCE)
			|| !CBS_get_asn1(&SidContentInfo, &SidContentType, CBS_ASN1_OBJECT)
			|| !CBS_get_asn1(&SidContentInfo, &SidContent, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0)
		)
		{
			DMibErrorCryptography("Cannot read the PKCS#7 envelope to identify the timestamp signer");
		}

		CBS SidSignedData;
		if (!CBS_get_asn1(&SidContent, &SidSignedData, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot locate SignedData in the timestamp token");

		CBS SidVersion, SidDigestAlgorithms, SidEncapContentInfo;
		if
		(
			!CBS_get_asn1(&SidSignedData, &SidVersion, CBS_ASN1_INTEGER)
			|| !CBS_get_asn1(&SidSignedData, &SidDigestAlgorithms, CBS_ASN1_SET)
			|| !CBS_get_asn1(&SidSignedData, &SidEncapContentInfo, CBS_ASN1_SEQUENCE)
		)
		{
			DMibErrorCryptography("Cannot read the SignedData header to locate the timestamp signer");
		}

		if (CBS_len(&SidSignedData) > 0 && CBS_peek_asn1_tag(&SidSignedData, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
		{
			CBS Certificates;
			CBS_get_asn1(&SidSignedData, &Certificates, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0);
		}

		if (CBS_len(&SidSignedData) > 0 && CBS_peek_asn1_tag(&SidSignedData, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 1))
		{
			CBS Crls;
			CBS_get_asn1(&SidSignedData, &Crls, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 1);
		}

		CBS SidSignerInfos, SidSignerInfo;
		if (!CBS_get_asn1(&SidSignedData, &SidSignerInfos, CBS_ASN1_SET) || !CBS_get_asn1(&SidSignerInfos, &SidSignerInfo, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot locate the first SignerInfo in the timestamp token");

		CBS SidSignerInfoVersion;
		if (!CBS_get_asn1(&SidSignerInfo, &SidSignerInfoVersion, CBS_ASN1_INTEGER))
			DMibErrorCryptography("Cannot read the version of the first SignerInfo");

		CBS SelSidElement;
		CBS_ASN1_TAG SelSidTag = 0;
		size_t SelSidHeaderLen = 0;
		if (!CBS_get_any_asn1_element(&SidSignerInfo, &SelSidElement, &SelSidTag, &SelSidHeaderLen))
			DMibErrorCryptography("Cannot read the identifier of the first timestamp signer");

		bool bSelSidIsSubjectKeyIdentifier = false;
		NContainer::CByteVector SelSignerSubjectKeyIdentifier;

		if ((SelSidTag & ~CBS_ASN1_CONSTRUCTED) == (CBS_ASN1_CONTEXT_SPECIFIC | 0))
		{
			CBS SidValue = SelSidElement;
			CBS SubjectKeyIdentifier;
			if (!CBS_get_asn1(&SidValue, &SubjectKeyIdentifier, SelSidTag))
				DMibErrorCryptography("Cannot read the subjectKeyIdentifier of the first timestamp signer");

			SelSignerSubjectKeyIdentifier = NContainer::CByteVector(CBS_data(&SubjectKeyIdentifier), CBS_len(&SubjectKeyIdentifier));
			bSelSidIsSubjectKeyIdentifier = true;
		}

		X509 *pSignerCert = nullptr;
		if (bSelSidIsSubjectKeyIdentifier)
		{
			for (int iCertificate = 0; iCertificate < sk_X509_num(pCerts); ++iCertificate)
			{
				X509 *pCert = sk_X509_value(pCerts, iCertificate);
				if (!pCert)
					continue;
				if (fg_SignerSidMatchesCert_SubjectKeyIdentifier(SelSignerSubjectKeyIdentifier, pCert))
				{
					pSignerCert = pCert;
					break;
				}
			}
		}
		else if (SelSidTag == CBS_ASN1_SEQUENCE)
		{
			for (int iCertificate = 0; iCertificate < sk_X509_num(pCerts); ++iCertificate)
			{
				X509 *pCert = sk_X509_value(pCerts, iCertificate);
				if (!pCert)
					continue;
				if (fg_SignerSidMatchesCert_IssuerAndSerial(SelSidElement, pCert))
				{
					pSignerCert = pCert;
					break;
				}
			}
		}
		else
			DMibErrorCryptography("Unsupported identifier type in SignerInfo.sid");

		if (!pSignerCert)
			DMibErrorCryptography("Could not identify the signer certificate in the timestamp token");

		X509_STORE *pStore = X509_STORE_new();
		if (!pStore)
			DMibErrorCryptography("Cannot create the timestamp trust store");
		auto CleanupStore = g_OnScopeExit / [&]
			{
				X509_STORE_free(pStore);
			}
		;

		if (_Options.m_TrustedCACertificates.f_IsEmpty())
			CCertificate::fs_GetSystemCertificates(pStore);
		else
		{
			for (auto const &AuthorityCertData : _Options.m_TrustedCACertificates)
			{
				X509 *pCACert = fg_LoadCertificate(AuthorityCertData);
				auto CleanupCA = g_OnScopeExit / [&]
					{
						X509_free(pCACert);
					}
				;

				ERR_clear_error();
				if (X509_STORE_add_cert(pStore, pCACert) != 1)
				{
					unsigned long Err = ERR_peek_last_error();
					if (ERR_GET_REASON(Err) != X509_R_CERT_ALREADY_IN_HASH_TABLE)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot add a certificate to the timestamp trust store"));
				}
			}
		}

		X509_STORE_CTX *pStoreCtx = X509_STORE_CTX_new();
		if (!pStoreCtx)
			DMibErrorCryptography("Cannot allocate a timestamp certificate verification context");
		auto CleanupStoreCtx = g_OnScopeExit / [&]
			{
				X509_STORE_CTX_free(pStoreCtx);
			}
		;

		STACK_OF(X509) * pChain = sk_X509_new_null();
		if (!pChain)
			DMibErrorCryptography("Cannot allocate the timestamp certificate chain");
		auto CleanupChain = g_OnScopeExit / [&]
			{
				sk_X509_free(pChain);
			}
		;

		for (int iCertificate = 0; iCertificate < sk_X509_num(pCerts); ++iCertificate)
		{
			X509 *pCert = sk_X509_value(pCerts, iCertificate);
			if (!pCert || pCert == pSignerCert)
				continue;
			sk_X509_push(pChain, pCert);
		}

		if (!X509_STORE_CTX_init(pStoreCtx, pStore, pSignerCert, pChain))
			DMibErrorCryptography("Cannot initialize timestamp certificate verification");

		X509_VERIFY_PARAM *pVerifyParam = X509_STORE_CTX_get0_param(pStoreCtx);
		if (!pVerifyParam)
			DMibErrorCryptography("Cannot access the timestamp certificate verification settings");

		// Only allow a partial chain when the store entries are themselves trust anchors.
		if (!_Options.m_TrustedCACertificates.f_IsEmpty() || CCertificate::fs_SystemStoreCertificatesAreAnchors())
			X509_STORE_CTX_set_flags(pStoreCtx, X509_V_FLAG_PARTIAL_CHAIN);

		if (!X509_VERIFY_PARAM_set_purpose(pVerifyParam, X509_PURPOSE_TIMESTAMP_SIGN))
			DMibErrorCryptography("Cannot set the certificate purpose to timestamp signing");

		if (!_TimestampInfo.m_GenTimeUtc.f_IsValid())
			DMibErrorCryptography("The timestamp has no valid generation time");

		uint64 UnixSeconds = NTime::CTimeConvert(_TimestampInfo.m_GenTimeUtc).f_UnixSeconds();
		if (UnixSeconds > static_cast<uint64>(std::numeric_limits<time_t>::max()))
			DMibErrorCryptography("The timestamp predates 1970-01-01 UTC or exceeds the maximum time_t value");

		X509_VERIFY_PARAM_set_time(pVerifyParam, static_cast<time_t>(UnixSeconds));

		int nVerifyResult = X509_verify_cert(pStoreCtx);
		if (nVerifyResult != 1)
		{
			int nError = X509_STORE_CTX_get_error(pStoreCtx);
			NStr::CStr ErrorStr = X509_verify_cert_error_string(nError);
			DMibErrorCryptography("Timestamp certificate chain check failed: {}"_f << ErrorStr);
		}

		CBS Pkcs7CBS;
		CBS_init(&Pkcs7CBS, pPKCS7->ber_bytes, pPKCS7->ber_len);

		CBS ContentInfo, ContentType, Content;
		if
		(
			!CBS_get_asn1(&Pkcs7CBS, &ContentInfo, CBS_ASN1_SEQUENCE)
			|| !CBS_get_asn1(&ContentInfo, &ContentType, CBS_ASN1_OBJECT)
			|| !CBS_get_asn1(&ContentInfo, &Content, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0)
		)
		{
			DMibErrorCryptography("Cannot read the PKCS#7 envelope to verify the timestamp signature");
		}

		CBS SignedData;
		if (!CBS_get_asn1(&Content, &SignedData, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Expected a SignedData sequence for timestamp verification");

		CBS Version, DigestAlgorithms, EncapContentInfo;
		if
		(
			!CBS_get_asn1(&SignedData, &Version, CBS_ASN1_INTEGER)
			|| !CBS_get_asn1(&SignedData, &DigestAlgorithms, CBS_ASN1_SET)
			|| !CBS_get_asn1(&SignedData, &EncapContentInfo, CBS_ASN1_SEQUENCE)
		)
		{
			DMibErrorCryptography("Cannot read the SignedData header for timestamp verification");
		}

		CBS EncapContentType, TstInfoTagged, TstInfoOctetString;
		if
		(
			!CBS_get_asn1(&EncapContentInfo, &EncapContentType, CBS_ASN1_OBJECT)
			|| !CBS_get_asn1(&EncapContentInfo, &TstInfoTagged, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0)
			|| !CBS_get_asn1(&TstInfoTagged, &TstInfoOctetString, CBS_ASN1_OCTETSTRING)
		)
		{
			DMibErrorCryptography("Cannot extract the signed timestamp content");
		}

		CBS ContentToSign = TstInfoOctetString;

		if (CBS_len(&SignedData) > 0 && CBS_peek_asn1_tag(&SignedData, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
		{
			CBS Certificates;
			CBS_get_asn1(&SignedData, &Certificates, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0);
		}

		if (CBS_len(&SignedData) > 0 && CBS_peek_asn1_tag(&SignedData, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 1))
		{
			CBS Crls;
			CBS_get_asn1(&SignedData, &Crls, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 1);
		}

		CBS SignerInfos, SignerInfo;
		if (!CBS_get_asn1(&SignedData, &SignerInfos, CBS_ASN1_SET) || !CBS_get_asn1(&SignerInfos, &SignerInfo, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read the timestamp SignerInfo");

		CBS SignerInfoVersion;
		if (!CBS_get_asn1(&SignerInfo, &SignerInfoVersion, CBS_ASN1_INTEGER))
			DMibErrorCryptography("Cannot read the SignerInfo version");

		CBS SidElement;
		CBS_ASN1_TAG SidTag = 0;
		size_t SidHeaderLen = 0;
		bool bSidIsSubjectKeyIdentifier = false;
		NContainer::CByteVector SignerSubjectKeyIdentifier;
		if (!CBS_get_any_asn1_element(&SignerInfo, &SidElement, &SidTag, &SidHeaderLen))
			DMibErrorCryptography("Cannot read the signer identifier in SignerInfo");

		if (SidTag == CBS_ASN1_SEQUENCE)
			fg_VerifyIssuerAndSerial(SidElement, pSignerCert, "SignerInfo.sid");
		else if ((SidTag & ~CBS_ASN1_CONSTRUCTED) == (CBS_ASN1_CONTEXT_SPECIFIC | 0))
		{
			CBS SidValue = SidElement;
			CBS SubjectKeyIdentifier;
			if (!CBS_get_asn1(&SidValue, &SubjectKeyIdentifier, SidTag))
				DMibErrorCryptography("Cannot read subjectKeyIdentifier in SignerInfo");

			SignerSubjectKeyIdentifier = NContainer::CByteVector(CBS_data(&SubjectKeyIdentifier), CBS_len(&SubjectKeyIdentifier));
			bSidIsSubjectKeyIdentifier = true;
		}
		else
			DMibErrorCryptography("Unsupported identifier type in SignerInfo.sid");

		CBS SignerInfoDigestAlgorithm;
		if (!CBS_get_asn1(&SignerInfo, &SignerInfoDigestAlgorithm, CBS_ASN1_SEQUENCE))
			DMibErrorCryptography("Cannot read the digest algorithm in SignerInfo");

		CBS SignedAttrsElement;
		bool bHasSignedAttrs = false;
		if (CBS_len(&SignerInfo) > 0 && CBS_peek_asn1_tag(&SignerInfo, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
		{
			if (!CBS_get_asn1_element(&SignerInfo, &SignedAttrsElement, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
				DMibErrorCryptography("Cannot read the signedAttrs field in SignerInfo");
			bHasSignedAttrs = true;
		}

		CBS SignatureAlgorithm, SignatureValue;
		if (!CBS_get_asn1(&SignerInfo, &SignatureAlgorithm, CBS_ASN1_SEQUENCE) || !CBS_get_asn1(&SignerInfo, &SignatureValue, CBS_ASN1_OCTETSTRING))
			DMibErrorCryptography("Cannot read the timestamp signature algorithm or value");

		EVP_PKEY *pPublicKey = X509_get_pubkey(pSignerCert);
		if (!pPublicKey)
			DMibErrorCryptography("Cannot read the public key of the timestamp signer");
		auto CleanupPublicKey = g_OnScopeExit / [&]
			{
				EVP_PKEY_free(pPublicKey);
			}
		;

		CBS SignerInfoDigestAlgOID;
		if (!CBS_get_asn1_element(&SignerInfoDigestAlgorithm, &SignerInfoDigestAlgOID, CBS_ASN1_OBJECT))
			DMibErrorCryptography("Cannot read the signer digest algorithm OID");

		unsigned char const *pDigestOIDData = CBS_data(&SignerInfoDigestAlgOID);
		ASN1_OBJECT *pDigestAlgObj = d2i_ASN1_OBJECT(nullptr, &pDigestOIDData, CBS_len(&SignerInfoDigestAlgOID));
		if (!pDigestAlgObj)
			DMibErrorCryptography("Cannot decode the signer digest algorithm OID");
		auto CleanupDigestAlg = g_OnScopeExit / [&]
			{
				ASN1_OBJECT_free(pDigestAlgObj);
			}
		;

		int nDigestNID = OBJ_obj2nid(pDigestAlgObj);
		if (nDigestNID != NID_sha256 && nDigestNID != NID_sha384 && nDigestNID != NID_sha512)
			DMibErrorCryptography("Unsupported timestamp signer digest algorithm");

		EVP_MD const *pDigest = EVP_get_digestbynid(nDigestNID);
		if (!pDigest)
			DMibErrorCryptography("Unsupported timestamp signer digest algorithm");

		NContainer::CByteVector ContentDigest = fg_CreateDigest(pDigest, ContentToSign);

		int nSignerDerLen = i2d_X509(pSignerCert, nullptr);
		if (nSignerDerLen <= 0)
			DMibErrorCryptography("Cannot determine the encoded size of the timestamp signer certificate");
		NContainer::CByteVector SignerCertDer;
		SignerCertDer.f_SetLen(nSignerDerLen);
		unsigned char *pDerCursor = SignerCertDer.f_GetArray();
		if (i2d_X509(pSignerCert, &pDerCursor) != nSignerDerLen)
			DMibErrorCryptography("Cannot encode the timestamp signer certificate as DER");

		if (bSidIsSubjectKeyIdentifier)
		{
			if (!fg_SignerSidMatchesCert_SubjectKeyIdentifier(SignerSubjectKeyIdentifier, pSignerCert))
				DMibErrorCryptography("Could not match the subjectKeyIdentifier in SignerInfo to the signer certificate");
		}

		bool bFoundContentType = false;
		bool bFoundMessageDigest = false;
		bool bFoundEssCertId = false;

		if (bHasSignedAttrs)
		{
			CBS SignedAttrsTagged = SignedAttrsElement;
			if (!CBS_get_asn1(&SignedAttrsTagged, &SignedAttrsTagged, CBS_ASN1_CONTEXT_SPECIFIC | CBS_ASN1_CONSTRUCTED | 0))
				DMibErrorCryptography("Cannot decode the signed attributes in SignerInfo");

			CBS SignedAttrsSet = SignedAttrsTagged;

			auto fValidateSigningCertificate = [&](CBS _AttrValues, bool _bV2)
				{
					CBS AttrValuesCopy = _AttrValues;
					CBS SigningCertificate;
					if (!CBS_get_asn1(&AttrValuesCopy, &SigningCertificate, CBS_ASN1_SEQUENCE))
						DMibErrorCryptography("Cannot read the signing certificate attribute");
					if (CBS_len(&AttrValuesCopy) != 0)
						DMibErrorCryptography("Trailing data after the signing certificate attribute value");

					CBS CertsSequence;
					if (!CBS_get_asn1(&SigningCertificate, &CertsSequence, CBS_ASN1_SEQUENCE))
						DMibErrorCryptography("Cannot read the list of signing certificate identifiers");
					if (CBS_len(&CertsSequence) == 0)
						DMibErrorCryptography("The signing certificate attribute contains no certificate identifiers");

					CBS EssCert;
					if (!CBS_get_asn1(&CertsSequence, &EssCert, CBS_ASN1_SEQUENCE))
						DMibErrorCryptography("Cannot read the first signing certificate identifier");

					EVP_MD const *pCertHashDigest = _bV2 ? EVP_sha256() : EVP_sha1();

					if (_bV2 && CBS_len(&EssCert) > 0 && CBS_peek_asn1_tag(&EssCert, CBS_ASN1_SEQUENCE))
					{
						CBS HashAlgorithm;
						if (!CBS_get_asn1(&EssCert, &HashAlgorithm, CBS_ASN1_SEQUENCE))
							DMibErrorCryptography("Cannot read the hash algorithm in SigningCertificateV2");
						CBS HashAlgOidElement;
						if (!CBS_get_asn1_element(&HashAlgorithm, &HashAlgOidElement, CBS_ASN1_OBJECT))
							DMibErrorCryptography("Cannot read the hash algorithm OID in SigningCertificateV2");
						unsigned char const *pAlgData = CBS_data(&HashAlgOidElement);
						ASN1_OBJECT *pAlgObj = d2i_ASN1_OBJECT(nullptr, &pAlgData, CBS_len(&HashAlgOidElement));
						if (!pAlgObj)
							DMibErrorCryptography("Cannot decode the SigningCertificateV2 digest OID");
						auto CleanupAlgObj = g_OnScopeExit / [&]
							{
								ASN1_OBJECT_free(pAlgObj);
							}
						;
						int nAlgNid = OBJ_obj2nid(pAlgObj);
						EVP_MD const *pResolvedDigest = EVP_get_digestbynid(nAlgNid);
						if (!pResolvedDigest)
							DMibErrorCryptography("Unsupported digest in SigningCertificateV2");
						pCertHashDigest = pResolvedDigest;

						if (CBS_len(&HashAlgorithm) > 0)
						{
							CBS Parameters;
							if (!CBS_get_asn1(&HashAlgorithm, &Parameters, CBS_ASN1_NULL))
								DMibErrorCryptography("Expected absent or NULL digest parameters in SigningCertificateV2");
							if (CBS_len(&HashAlgorithm) != 0)
								DMibErrorCryptography("Expected absent or NULL digest parameters in SigningCertificateV2");
						}
					}

					CBS CertHash;
					if (!CBS_get_asn1(&EssCert, &CertHash, CBS_ASN1_OCTETSTRING))
						DMibErrorCryptography("Cannot read certHash in the signing certificate identifier");
					NContainer::CByteVector ExpectedDigest = fg_CreateDigest(pCertHashDigest, SignerCertDer.f_GetArray(), SignerCertDer.f_GetLen());
					if (CBS_len(&CertHash) != ExpectedDigest.f_GetLen() || memcmp(CBS_data(&CertHash), ExpectedDigest.f_GetArray(), ExpectedDigest.f_GetLen()) != 0)
						DMibErrorCryptography("The certHash in the signing certificate attribute differs from the digest of the signer certificate");

					// certHash identifies the signer certificate even when issuerSerial is absent.
					if (CBS_len(&EssCert) > 0)
					{
						CBS IssuerSerial;
						if (!CBS_get_asn1(&EssCert, &IssuerSerial, CBS_ASN1_SEQUENCE))
							DMibErrorCryptography("Cannot read issuerSerial in the signing certificate identifier");
					}

					if (CBS_len(&EssCert) != 0)
						DMibErrorCryptography("Trailing data in the signing certificate identifier");
				}
			;

			while (CBS_len(&SignedAttrsSet) > 0)
			{
				CBS Attribute;
				if (!CBS_get_asn1(&SignedAttrsSet, &Attribute, CBS_ASN1_SEQUENCE))
					DMibErrorCryptography("Expected a sequence for each signed attribute");

				CBS AttrTypeElement;
				CBS_ASN1_TAG AttrTypeTag;
				size_t AttrTypeHeaderLen = 0;
				if (!CBS_get_any_asn1_element(&Attribute, &AttrTypeElement, &AttrTypeTag, &AttrTypeHeaderLen) || AttrTypeTag != CBS_ASN1_OBJECT)
					DMibErrorCryptography("Expected an OID for the signed attribute type");

				CBS AttrValues;
				if (!CBS_get_asn1(&Attribute, &AttrValues, CBS_ASN1_SET))
					DMibErrorCryptography("Expected a set of values for the signed attribute");

				unsigned char const *pAttrOid = CBS_data(&AttrTypeElement);
				ASN1_OBJECT *pAttrObj = d2i_ASN1_OBJECT(nullptr, &pAttrOid, CBS_len(&AttrTypeElement));
				if (!pAttrObj)
					DMibErrorCryptography("Cannot decode the signed attribute OID");
				auto CleanupAttrObj = g_OnScopeExit / [&]
					{
						ASN1_OBJECT_free(pAttrObj);
					}
				;

				int nAttrNid = OBJ_obj2nid(pAttrObj);

				COidMatcher AttrOidMatcher(nAttrNid, pAttrObj);

				if (AttrOidMatcher.f_Equals(gc_NidPkcs9ContentType, gc_pOid_Pkcs9ContentType))
				{
					CBS AttrValuesCopy = AttrValues;
					CBS ContentTypeValueElement;
					CBS_ASN1_TAG ContentTypeTag;
					size_t ContentTypeHeaderLen = 0;
					if (!CBS_get_any_asn1_element(&AttrValuesCopy, &ContentTypeValueElement, &ContentTypeTag, &ContentTypeHeaderLen) || ContentTypeTag != CBS_ASN1_OBJECT)
						DMibErrorCryptography("Expected an OID in the contentType attribute");
					if (CBS_len(&AttrValuesCopy) != 0)
						DMibErrorCryptography("Trailing data in the contentType attribute");

					unsigned char const *pContentOid = CBS_data(&ContentTypeValueElement);
					ASN1_OBJECT *pContentObj = d2i_ASN1_OBJECT(nullptr, &pContentOid, CBS_len(&ContentTypeValueElement));
					if (!pContentObj)
						DMibErrorCryptography("Cannot decode the contentType OID");
					auto CleanupContentObj = g_OnScopeExit / [&]
						{
							ASN1_OBJECT_free(pContentObj);
						}
					;

					int nContentNid = OBJ_obj2nid(pContentObj);
					COidMatcher ContentMatcher(nContentNid, pContentObj);
					if (!ContentMatcher.f_Equals(gc_NidTstInfo, gc_pOid_TSTInfo))
						DMibErrorCryptography("Expected TSTInfo in the signed contentType attribute");

					bFoundContentType = true;
				}
				else if (AttrOidMatcher.f_Equals(gc_NidPkcs9MessageDigest, gc_pOid_Pkcs9MessageDigest))
				{
					CBS AttrValuesCopy = AttrValues;
					CBS DigestValue;
					if (!CBS_get_asn1(&AttrValuesCopy, &DigestValue, CBS_ASN1_OCTETSTRING))
						DMibErrorCryptography("Expected an octet string in the messageDigest attribute");
					if (CBS_len(&AttrValuesCopy) != 0)
						DMibErrorCryptography("Trailing data in the messageDigest attribute");

					if (CBS_len(&DigestValue) != ContentDigest.f_GetLen() || memcmp(CBS_data(&DigestValue), ContentDigest.f_GetArray(), ContentDigest.f_GetLen()) != 0)
						DMibErrorCryptography("The signed messageDigest differs from the digest of TSTInfo");

					bFoundMessageDigest = true;
				}
				else if (AttrOidMatcher.f_Equals(gc_NidSigningCertificate, gc_pOid_SigningCertificate))
				{
					fValidateSigningCertificate(AttrValues, false);
					bFoundEssCertId = true;
				}
				else if (AttrOidMatcher.f_Equals(gc_NidSigningCertificateV2, gc_pOid_SigningCertificateV2))
				{
					fValidateSigningCertificate(AttrValues, true);
					bFoundEssCertId = true;
				}
			}

			if (!bFoundContentType)
				DMibErrorCryptography("The timestamp signer omitted the contentType attribute");
			if (!bFoundMessageDigest)
				DMibErrorCryptography("The timestamp signer omitted the messageDigest attribute");
			if (!bFoundEssCertId)
				DMibErrorCryptography("Expected a SigningCertificate or SigningCertificateV2 attribute");
		}
		else
			DMibErrorCryptography("The timestamp token has no signed attributes");

		EVP_MD_CTX *pMDCtx = EVP_MD_CTX_create();
		if (!pMDCtx)
			DMibErrorCryptography("Cannot allocate a timestamp signature verification context");
		auto CleanupMDCtx = g_OnScopeExit / [&]
			{
				EVP_MD_CTX_destroy(pMDCtx);
			}
		;

		if (EVP_DigestVerifyInit(pMDCtx, nullptr, pDigest, nullptr, pPublicKey) != 1)
			DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot initialize timestamp signature verification"));

		if (bHasSignedAttrs)
		{
			NContainer::CByteVector SignedAttrsData(CBS_data(&SignedAttrsElement), CBS_len(&SignedAttrsElement));
			if (SignedAttrsData.f_IsEmpty())
				DMibErrorCryptography("The encoded signedAttrs field is empty");

			// The signed encoding uses the SET tag in place of the context-specific tag in SignerInfo.
			SignedAttrsData[0] = 0x31;
			if (EVP_DigestVerifyUpdate(pMDCtx, SignedAttrsData.f_GetArray(), SignedAttrsData.f_GetLen()) != 1)
				DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot hash the signed timestamp attributes"));
		}
		else
		{
			if (EVP_DigestVerifyUpdate(pMDCtx, CBS_data(&ContentToSign), CBS_len(&ContentToSign)) != 1)
				DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot hash the signed timestamp content"));
		}

		int nSigVerifyResult = EVP_DigestVerifyFinal(pMDCtx, CBS_data(&SignatureValue), CBS_len(&SignatureValue));
		if (nSigVerifyResult != 1)
		{
			if (nSigVerifyResult == 0)
				DMibErrorCryptography("Timestamp signature verification failed");
			else
				DMibErrorCryptography(NBoringSSL::fg_GetExceptionStr("Cannot verify the timestamp signature"));
		}

		return true;
	}

	// Returns true or throws on a digest or algorithm mismatch. This check alone does not authenticate the token.
	bool fg_ValidateTimestampImprint(CTimestampInfo const &_TimestampInfo, NContainer::CByteVector const &_ExpectedDigest, EDigestType _ExpectedDigestType)
	{
		if (_TimestampInfo.m_MessageImprintAlgorithm != _ExpectedDigestType)
		{
			CStr ErrorMsg = "Expected message imprint algorithm {} but the token specifies {}"_f << (int32)_ExpectedDigestType << (int32)_TimestampInfo.m_MessageImprintAlgorithm;
			DMibErrorCryptography(ErrorMsg);
		}

		if (_TimestampInfo.m_MessageImprint.f_GetLen() != _ExpectedDigest.f_GetLen())
		{
			CStr ErrorMsg = "Expected a {}-byte message imprint but the token contains {} bytes"_f << _ExpectedDigest.f_GetLen() << _TimestampInfo.m_MessageImprint.f_GetLen();
			DMibErrorCryptography(ErrorMsg);
		}

		if (memcmp(_TimestampInfo.m_MessageImprint.f_GetArray(), _ExpectedDigest.f_GetArray(), _ExpectedDigest.f_GetLen()) != 0)
			DMibErrorCryptography("The timestamp message imprint differs from the supplied digest");

		return true;
	}

	// Returns the verified timestamp or throws if the signature, imprint or any requested constraint fails.
	auto fg_VerifyTimestamp
		(
			NContainer::CByteVector const &_TimestampToken
			, NContainer::CByteVector const &_ExpectedDigest
			, EDigestType _ExpectedDigestType
			, CTimestampVerificationOptions const &_Options
		)
		-> CTimestampInfo
	{
		CTimestampInfo Info = fg_ParseTimestampToken(_TimestampToken);

		fg_VerifyTimestampSignature(_TimestampToken, Info, _Options);

		fg_ValidateTimestampImprint(Info, _ExpectedDigest, _ExpectedDigestType);

		if (_Options.f_HasNonce())
		{
			if (Info.m_Nonce.f_IsEmpty())
				DMibErrorCryptography("The timestamp token lacks the requested nonce");
			if
			(
				Info.m_Nonce.f_GetLen() != _Options.m_ExpectedNonce.f_GetLen()
				|| memcmp(Info.m_Nonce.f_GetArray(), _Options.m_ExpectedNonce.f_GetArray(), _Options.m_ExpectedNonce.f_GetLen()) != 0
			)
			{
				DMibErrorCryptography("The timestamp nonce differs from the requested nonce");
			}
		}

		if (_Options.f_HasPolicy())
		{
			if (Info.m_Policy != _Options.m_ExpectedPolicy)
				DMibErrorCryptography("The timestamp policy differs from the required policy");
		}

		if (_Options.f_HasMinimumTime())
		{
			if (!Info.m_GenTimeUtc.f_IsValid())
				DMibErrorCryptography("Cannot check the lower time bound without a timestamp generation time");
			if (Info.m_GenTimeUtc < _Options.m_MinimumGenTime)
				DMibErrorCryptography("The timestamp predates the earliest allowed time");
		}

		if (_Options.f_HasMaximumTime())
		{
			if (!Info.m_GenTimeUtc.f_IsValid())
				DMibErrorCryptography("Cannot check the upper time bound without a timestamp generation time");
			if (Info.m_GenTimeUtc > _Options.m_MaximumGenTime)
				DMibErrorCryptography("The timestamp is later than the latest allowed time");
		}

		if (_Options.f_HasAccuracyLimit())
		{
			if (!Info.m_bHasAccuracy)
				DMibErrorCryptography("The timestamp token omits the required accuracy");
			if (Info.m_Accuracy > _Options.m_MaxAccuracy)
				DMibErrorCryptography("The maximum deviation reported in the timestamp exceeds the configured limit");
		}

		return Info;
	}
}
