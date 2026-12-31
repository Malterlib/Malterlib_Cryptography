// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Cryptography_SignFiles.h"

#include <cstring>

#include <Mib/Concurrency/AsyncDestroy>
#include <Mib/Cryptography/PublicCrypto>
#include <Mib/Cryptography/BoringSSL>
#include <Mib/Encoding/Base64>
#include <Mib/File/DirectoryManifest>
#include <Mib/File/File>
#include <Mib/File/Generators>
#include <Mib/Web/HttpClient>

#include "Malterlib_Cryptography_Hash_MD5.h"
#include "Malterlib_Cryptography_Hash_SHA.h"
#include "Malterlib_Cryptography_Certificate.h"
#include "Malterlib_Cryptography_Timestamp.h"

namespace NMib::NCryptography
{
	namespace
	{
		using namespace NBoringSSL;
		using namespace NStr;

		int fg_DigestTypeToNID(EDigestType _DigestType)
		{
			switch (_DigestType)
			{
			case EDigestType_SHA256: return NID_sha256;
			case EDigestType_SHA384: return NID_sha384;
			case EDigestType_SHA512: return NID_sha512;
			default: DMibErrorCryptography("Unsupported timestamp digest algorithm");
			}
		}

		NContainer::CByteVector fg_GenerateTimestampRequest(NContainer::CByteVector const &_MessageDigest, EDigestType _DigestType)
		{
			CBB RequestCBB, TimestampRequest, MessageImprint, HashAlgorithm;

			if (!CBB_init(&RequestCBB, 256))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot allocate the timestamp request buffer"));

			auto CleanupCBB = g_OnScopeExit / [&]
				{
					CBB_cleanup(&RequestCBB);
				}
			;

			if (!CBB_add_asn1(&RequestCBB, &TimestampRequest, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot start the timestamp request"));

			if (!CBB_add_asn1_uint64(&TimestampRequest, 1))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the timestamp request version"));

			if (!CBB_add_asn1(&TimestampRequest, &MessageImprint, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot start the timestamp message imprint"));

			if (!CBB_add_asn1(&MessageImprint, &HashAlgorithm, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the message imprint algorithm"));

			int nNID = fg_DigestTypeToNID(_DigestType);
			ASN1_OBJECT *pObj = OBJ_nid2obj(nNID);
			if (!pObj)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot look up the digest algorithm OID"));

			CBB ObjectCBB;
			if (!CBB_add_asn1(&HashAlgorithm, &ObjectCBB, CBS_ASN1_OBJECT))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot start the digest algorithm OID"));

			if (!CBB_add_bytes(&ObjectCBB, OBJ_get0_data(pObj), OBJ_length(pObj)))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the digest algorithm OID"));

			CBB NullCBB;
			if (!CBB_add_asn1(&HashAlgorithm, &NullCBB, CBS_ASN1_NULL))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the NULL digest parameters"));

			if (!CBB_flush(&MessageImprint))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot finish encoding the digest algorithm"));

			if (!CBB_add_asn1_octet_string(&MessageImprint, _MessageDigest.f_GetArray(), _MessageDigest.f_GetLen()))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot encode the signature digest"));

			if (!CBB_flush(&TimestampRequest))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot finish encoding the message imprint"));

			// Verification needs the signer certificate in the returned token.
			if (!CBB_add_asn1_bool(&TimestampRequest, 1))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot request the timestamp signing certificate"));

			if (!CBB_flush(&RequestCBB))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot finish encoding the timestamp request"));

			uint8 *pData = nullptr;
			size_t nLen = 0;
			if (!CBB_finish(&RequestCBB, &pData, &nLen))
				DMibErrorCryptography(fg_GetExceptionStr("Cannot extract the encoded timestamp request"));

			NContainer::CByteVector Result(pData, nLen);
			OPENSSL_free(pData);

			return Result;
		}

		// A successful response supplies a token. The caller must still verify its signature and message imprint.
		NContainer::CByteVector fg_ParseTimestampResponse(NContainer::CByteVector const &_ResponseData)
		{
			CBS ResponseCBS, TimestampResponse, StatusInfo;
			CBS_init(&ResponseCBS, _ResponseData.f_GetArray(), _ResponseData.f_GetLen());

			if (!CBS_get_asn1(&ResponseCBS, &TimestampResponse, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography("Expected an ASN.1 sequence in the timestamp response");

			if (!CBS_get_asn1(&TimestampResponse, &StatusInfo, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography("Missing or malformed PKIStatusInfo in the timestamp response");

			uint64_t nStatus = 0;
			if (!CBS_get_asn1_uint64(&StatusInfo, &nStatus))
			{
				CStr ErrorMsg = "Cannot read the status code in the timestamp response";
				DMibErrorCryptography(ErrorMsg);
			}

			if (nStatus != 0 && nStatus != 1)
			{
				CStr ErrorMsg = "The timestamp authority returned PKI status {}"_f << nStatus;
				DMibErrorCryptography(ErrorMsg);
			}

			CBS TokenCBS;
			if (!CBS_get_asn1_element(&TimestampResponse, &TokenCBS, CBS_ASN1_SEQUENCE))
				DMibErrorCryptography("Missing or malformed token in the timestamp response");

			unsigned char const *pTokenData = CBS_data(&TokenCBS);
			PKCS7 *pToken = d2i_PKCS7(nullptr, &pTokenData, CBS_len(&TokenCBS));
			if (!pToken)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot decode the returned PKCS#7 timestamp token"));

			PKCS7_free(pToken);

			return NContainer::CByteVector(CBS_data(&TokenCBS), CBS_len(&TokenCBS));
		}

		auto fg_RequestTimestamp(NConcurrency::TCActor<NWeb::CHttpClientActor> _HttpClientActor, NStr::CStr _TimestampURL, NContainer::CByteVector _MessageDigest, EDigestType _DigestType)
			-> NConcurrency::TCFuture<NContainer::CByteVector>
		{
			auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not request a timestamp");

			NContainer::CByteVector RequestData = fg_GenerateTimestampRequest(_MessageDigest, _DigestType);

			NWeb::CHttpClientActor::CRequest Request;
			Request.m_URL = fg_Move(_TimestampURL);
			Request.m_Method = NWeb::CHttpClientActor::EMethod_POST;
			Request.m_Headers["Content-Type"] = "application/timestamp-query";
			Request.m_SendData = fg_Move(RequestData);
			Request.m_MaxBodySize = 1024 * 1024;

			auto Result = co_await _HttpClientActor(&NWeb::CHttpClientActor::f_SendRequest, fg_Move(Request)).f_Timeout(60.0, "The timestamp request timed out after 60 seconds");

			if (Result.m_StatusCode != 200)
				co_return DMibErrorInstance("The timestamp server returned HTTP {} {}"_f << Result.m_StatusCode << Result.m_StatusMessage);

			if (Result.m_bBodyTruncated)
				co_return DMibErrorInstance("The timestamp response exceeds 1 MiB");

			NContainer::CByteVector ResponseBytes = NContainer::CByteVector::fs_FromString(Result.m_Body);

			co_return fg_ParseTimestampResponse(ResponseBytes);
		}

		NStr::CStr fg_DigestTypeToStr(EDigestType _DigestType)
		{
			switch (_DigestType)
			{
			case EDigestType_SHA512: return "SHA512";
			case EDigestType_SHA384: return "SHA384";
			case EDigestType_SHA256: return "SHA256";
			default: break;
			}

			return "Unknown";
		}

		// The timestamp covers the signature bytes. Use the imprint algorithm recorded in the token.
		auto fg_VerifySignatureTimestamp
			(
				NContainer::CByteVector const &_TimestampToken
				, NContainer::CByteVector const &_Signature
				, NContainer::TCVector<NContainer::CByteVector> const &_TrustedCAs
			)
			-> NTime::CTime
		{
			auto DigestType = fg_ParseTimestampToken(_TimestampToken).m_MessageImprintAlgorithm;

			NContainer::CByteVector SignatureDigest;
			auto fSetDigest = [&](auto const &_Digest)
				{
					SignatureDigest = NContainer::CByteVector(_Digest.f_GetData(), _Digest.mc_Size);
				}
			;

			switch (DigestType)
			{
			case EDigestType_SHA256: fSetDigest(CHash_SHA256::fs_DigestFromData(_Signature)); break;
			case EDigestType_SHA384: fSetDigest(CHash_SHA384::fs_DigestFromData(_Signature)); break;
			case EDigestType_SHA512: fSetDigest(CHash_SHA512::fs_DigestFromData(_Signature)); break;
			default: DMibErrorCryptography("Unsupported timestamp digest algorithm {}"_f << (int32)DigestType);
			}

			CTimestampVerificationOptions Options;
			Options.m_TrustedCACertificates = _TrustedCAs;

			return fg_VerifyTimestamp(_TimestampToken, SignatureDigest, DigestType, Options).m_GenTimeUtc;
		}

		NFile::CDirectoryManifest fg_GetManifest(NStr::CStr const &_Path, bool _bIsDirectory, NFunction::TCFunctionNoAlloc<void ()> const &_fCheckAbort)
		{
			NFile::CDirectoryManifestConfig Config;
			Config.m_Flags |= NFile::EDirectoryManifestConfigFlag::mc_DisableDigest | NFile::EDirectoryManifestConfigFlag::mc_FailOnError;
			Config.m_Root = _Path;

			if (_bIsDirectory)
			{
				Config.f_Validate();

				return NFile::CDirectoryManifest::fs_GetManifest(Config, _fCheckAbort);
			}

			// A literal file name can contain wildcard characters that a manifest search would interpret.
			NFile::CDirectoryManifest Manifest;
			NStr::CStr RelativePath = NFile::CFile::fs_MakePathRelative(_Path, _Path);
			NFile::CFile::CFileChecksumState_SHA256 ChecksumState;

			auto &File = Manifest.m_Files[RelativePath];
			File.m_Attributes = NFile::CFile::fs_GetAttributesOnLink(_Path);
			NFile::CDirectoryManifest::fs_UpdateManifestFile(Config, RelativePath, File, RelativePath, &ChecksumState);

			return Manifest;
		}

		NContainer::CByteVector fg_GetSHA512(NContainer::CByteVector const &_Data)
		{
			auto Digest = CHash_SHA512::fs_DigestFromData(_Data);

			return NContainer::CByteVector((uint8 const *)&Digest, sizeof(Digest));
		}

		// The field order, spelling and final newline are part of the signed bytes in both formats.
		auto fg_GetPostQuantumMessage
			(
				ESignatureFormat _Format
				, CHashDigest_SHA512 const &_ContentDigest
				, NContainer::CByteVector const &_Certificate
				, NContainer::CByteVector const &_Signature
				, NContainer::CByteVector const &_TimestampToken
			)
			-> NContainer::CSecureByteVector
		{
			NStr::CStr Message
				= "Malterlib post-quantum code signature 1\nFormat: {}\nContent: {}\nCertificate: {}\nSignature: {}\nTimestampToken: {}\n"_f
				<< (_Format == ESignatureFormat::mc_Detached ? "Detached" : "Manifest")
				<< _ContentDigest.f_GetString()
				<< CHash_SHA512::fs_DigestFromData(_Certificate).f_GetString()
				<< CHash_SHA512::fs_DigestFromData(_Signature).f_GetString()
				<< (_TimestampToken.f_IsEmpty() ? NStr::CStr("none") : CHash_SHA512::fs_DigestFromData(_TimestampToken).f_GetString())
			;

			return NContainer::CSecureByteVector((uint8 const *)Message.f_GetStr(), Message.f_GetLen());
		}

		void fg_CheckPostQuantumSigner(CPostQuantumSigner const &_Signer)
		{
			using namespace NBoringSSL;

			EVP_PKEY *pKey = fg_LoadPrivateKey(_Signer.m_PrivateKey);
			auto CleanupKey = g_OnScopeExit / [&]
				{
					EVP_PKEY_free(pKey);
				}
			;

			if (!fg_KeyMatchesAllowedSetting(pKey, {CPublicKeySettings_MlDsa_87{}}))
				DMibErrorCryptography("The post-quantum signing key must be an ML-DSA-87 key");

			X509 *pCertificate = fg_LoadCertificate(_Signer.m_Certificate);
			auto CleanupCertificate = g_OnScopeExit / [&]
				{
					X509_free(pCertificate);
				}
			;

			ERR_clear_error();
			if (X509_check_private_key(pCertificate, pKey) != 1)
				DMibErrorCryptography(fg_GetExceptionStr("Could not confirm that the private key matches the post-quantum signing certificate"));
		}

		// Only signing requires a recent token. Verification can take place years later.
		void fg_CheckTimestampFreshness(NTime::CTime const &_TimestampTime, NTime::CTime const &_Now)
		{
			auto MaxDifference = NTime::CTimeSpanConvert::fs_CreateMinuteSpan(10);
			if (_TimestampTime < _Now - MaxDifference || _TimestampTime > _Now + MaxDifference)
				DMibErrorCryptography("Timestamp {} differs from the signing host time {} by more than 10 minutes"_f << _TimestampTime << _Now);
		}

		void fg_CheckValidAtTimestamp(NContainer::CByteVector const &_Certificate, NTime::CTime const &_TimestampTime)
		{
			auto IssueTime = CCertificate::fs_GetCertificateIssueTime(_Certificate);
			auto ExpirationTime = CCertificate::fs_GetCertificateExpirationTime(_Certificate);
			if (_TimestampTime < IssueTime || _TimestampTime >= ExpirationTime)
				DMibErrorCryptography("Timestamp {} must be at or after the certificate's notBefore ({}) and before notAfter ({})"_f << _TimestampTime << IssueTime << ExpirationTime);
		}

		struct CSignParams
		{
			NStr::CStr m_RootPath;
			NFile::CDirectoryManifest m_Manifest;
			NContainer::CSecureByteVector m_PrivateKey;
			NContainer::CByteVector m_Certificate;
			EDigestType m_DigestType;
			ESignatureFormat m_Format = ESignatureFormat::mc_Manifest;
			NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>> m_pAborted;
			bool m_bInputIsDirectory = false;
			NContainer::TCVector<NStr::CStr> m_TimestampURLs;
			NContainer::TCVector<NContainer::CByteVector> m_TimestampTrustedCAs;
			CPostQuantumSigner m_PostQuantumSigner;
		};

		NConcurrency::TCFuture<NEncoding::CEJsonSorted> fg_SignDetachedAsync(CSignParams _Params)
		{
			co_await NConcurrency::fg_ContinueRunningOnActor(NConcurrency::fg_ConcurrentActorHighCPU());

			auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not sign the input");

			using namespace NBoringSSL;

			auto pKey = fg_LoadPrivateKey(_Params.m_PrivateKey);
			auto CleanupKey = g_OnScopeExit / [&]
				{
					if (pKey)
						EVP_PKEY_free(pKey);
				}
			;

			auto pDigest = fg_GetDigest(_Params.m_DigestType, pKey);

			ERR_clear_error();
			auto pCtx = EVP_MD_CTX_create();
			if (!pCtx)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot allocate a signing context"));

			auto CleanupCtx = g_OnScopeExit / [&]
				{
					EVP_MD_CTX_destroy(pCtx);
				}
			;

			{
				X509 *pCertificate = fg_LoadCertificate(_Params.m_Certificate);
				auto CleanupCertificate = g_OnScopeExit / [&]
					{
						X509_free(pCertificate);
					}
				;

				ERR_clear_error();
				if (X509_check_private_key(pCertificate, pKey) != 1)
					co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Could not confirm that the private key matches the signing certificate"));
			}

			ERR_clear_error();
			if (EVP_DigestSignInit(pCtx, nullptr, pDigest, nullptr, pKey) != 1)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot initialize the signing context"));

			bool bPostQuantum = !_Params.m_PostQuantumSigner.m_Certificate.f_IsEmpty();
			if (bPostQuantum)
				fg_CheckPostQuantumSigner(_Params.m_PostQuantumSigner);

			CHash_SHA512 ContentHash;

			NEncoding::CEJsonSorted Result;
			Result["DigestAlgorithm"] = fg_DigestTypeToStr(_Params.m_DigestType);
			Result["Certificate"] = _Params.m_Certificate;

			uint64 MessageLength = 0;

			auto fAddToDigest = [&](void const *_pData, umint _Len)
				{
					if (!_Len)
						return;

					if (_Len > (TCLimitsInt<int64>::mc_Max - MessageLength))
						DMibErrorCryptography("The signed message length exceeds the signed 64-bit limit");

					MessageLength += _Len;

					if (bPostQuantum)
						ContentHash.f_AddData(_pData, _Len);

					ERR_clear_error();
					if (EVP_DigestSignUpdate(pCtx, _pData, _Len) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot update the digest for signing"));
				}
			;

			auto fAddUInt64 = [&](uint64 _Value)
				{
					auto ValueLE = NMib::fg_ByteSwapLE(_Value);
					fAddToDigest(&ValueLE, sizeof(ValueLE));
				}
			;

			auto fAddString = [&](NStr::CStr const &_String)
				{
					fAddUInt64(uint64(_String.f_GetLen()));
					fAddToDigest(_String.f_GetStr(), _String.f_GetLen());
				}
			;

			for (auto &ManifestEntry : _Params.m_Manifest.m_Files)
			{
				if (_Params.m_pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
					co_return DMibErrorInstance("Signing cancelled");

				// Keep local account names out of the signed manifest.
				ManifestEntry.m_Owner.f_Clear();
				ManifestEntry.m_Group.f_Clear();

				if (ManifestEntry.m_Length > TCLimitsInt<int64>::mc_Max)
					co_return DMibErrorInstance("The file length exceeds the signed 64-bit limit");

				if (ManifestEntry.f_IsFile())
				{
					if (_Params.m_Format == ESignatureFormat::mc_Manifest)
						fAddUInt64(ManifestEntry.m_Length);

					CHash_SHA256 FileHash;
					uint64 FileLength = 0;
					auto FileGenerator = NFile::fg_ReadFileGenerator(NFile::CReadFileGeneratorParams{.m_Path = _Params.m_RootPath / ManifestEntry.m_OriginalPath});

					for (auto iChunk = co_await fg_Move(FileGenerator).f_GetPipelinedIterator(); iChunk; co_await ++iChunk)
					{
						if (_Params.m_pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
							co_return DMibErrorInstance("Signing cancelled");

						auto const &Chunk = *iChunk;
						FileHash.f_AddData(Chunk.f_GetArray(), Chunk.f_GetLen());
						FileLength += Chunk.f_GetLen();

						fAddToDigest(Chunk.f_GetArray(), Chunk.f_GetLen());
					}

					if (ManifestEntry.m_Length != FileLength)
						co_return DMibErrorInstance("The file size changed during signing");

					ManifestEntry.m_Digest = FileHash.f_GetDigest();
					ManifestEntry.m_Length = FileLength;
				}
			}

			if (_Params.m_Format == ESignatureFormat::mc_Manifest)
			{
				Result["InputType"] = _Params.m_bInputIsDirectory ? "Directory" : "File";

				auto &ManifestJson = Result["Manifest"] = _Params.m_Manifest.f_ToJson();

				fAddString(ManifestJson.f_ToString(nullptr));

				Result["MessageLength"] = int64(MessageLength);
			}

			umint SignatureLength = 0;

			ERR_clear_error();
			if (EVP_DigestSignFinal(pCtx, nullptr, &SignatureLength) != 1)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot determine the signature size"));

			NContainer::CSecureByteVector Signature;

			ERR_clear_error();
			if (EVP_DigestSignFinal(pCtx, Signature.f_GetArray(SignatureLength), &SignatureLength) != 1)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot generate the signature"));

			Signature.f_SetLen(SignatureLength);
			Result["Signature"] = Signature.f_ToInsecure();

			NContainer::CByteVector TimestampToken;

			if (!_Params.m_TimestampURLs.f_IsEmpty())
			{
				NContainer::CByteVector SignatureDigest;
				switch (_Params.m_DigestType)
				{
				case EDigestType_SHA256:
					{
						CHash_SHA256 Hash;
						Hash.f_AddData(Signature.f_GetArray(), Signature.f_GetLen());
						auto Digest = Hash.f_GetDigest();
						SignatureDigest = NContainer::CByteVector((unsigned char const *)&Digest, sizeof(Digest));
					}
					break;
				case EDigestType_SHA384:
					{
						CHash_SHA384 Hash;
						Hash.f_AddData(Signature.f_GetArray(), Signature.f_GetLen());
						auto Digest = Hash.f_GetDigest();
						SignatureDigest = NContainer::CByteVector((unsigned char const *)&Digest, sizeof(Digest));
					}
					break;
				case EDigestType_SHA512:
					{
						CHash_SHA512 Hash;
						Hash.f_AddData(Signature.f_GetArray(), Signature.f_GetLen());
						auto Digest = Hash.f_GetDigest();
						SignatureDigest = NContainer::CByteVector((unsigned char const *)&Digest, sizeof(Digest));
					}
					break;
				default: co_return DMibErrorInstance("Unsupported timestamp digest algorithm");
				}

				bool bTimestampSuccess = false;
				CStr LastError;

				NConcurrency::TCActor<NWeb::CHttpClientActor> HttpClientActor = fg_Construct(NWeb::CHttpClientActor::CCertificateConfig{}, 30.0);

				auto HttpClientActorDestroy = co_await NConcurrency::fg_AsyncDestroy(HttpClientActor);

				for (auto const &URL : _Params.m_TimestampURLs)
				{
					if (_Params.m_pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
						co_return DMibErrorInstance("Signing cancelled");

					auto TimestampResult = co_await fg_RequestTimestamp(HttpClientActor, URL, SignatureDigest, _Params.m_DigestType).f_Wrap();

					if (!TimestampResult)
					{
						LastError = "Timestamp request to {} failed: {}"_f << URL << TimestampResult.f_GetExceptionStr();
						continue;
					}

					try
					{
						auto TimestampTime = fg_VerifySignatureTimestamp(*TimestampResult, Signature.f_ToInsecure(), _Params.m_TimestampTrustedCAs);
						fg_CheckTimestampFreshness(TimestampTime, NTime::CTime::fs_NowUTC());
						fg_CheckValidAtTimestamp(_Params.m_Certificate, TimestampTime);
						if (bPostQuantum)
							fg_CheckValidAtTimestamp(_Params.m_PostQuantumSigner.m_Certificate, TimestampTime);
					}
					catch (NException::CException const &_Exception)
					{
						LastError = "Cannot verify the timestamp from {}: {}"_f << URL << _Exception;
						continue;
					}

					TimestampToken = fg_Move(*TimestampResult);
					bTimestampSuccess = true;
					break;
				}

				if (!bTimestampSuccess)
					co_return DMibErrorInstance("No timestamp met the signing requirements. Last error: {}"_f << LastError);

				Result["TimestampToken"] = TimestampToken;
			}

			// Sign last to bind the exact token, or its absence, to the classical signature.
			if (bPostQuantum)
			{
				auto Message = fg_GetPostQuantumMessage(_Params.m_Format, ContentHash.f_GetDigest(), _Params.m_Certificate, Signature.f_ToInsecure(), TimestampToken);

				auto &PostQuantum = Result["PostQuantum"];
				PostQuantum["Certificate"] = _Params.m_PostQuantumSigner.m_Certificate;
				PostQuantum["Signature"] = CPublicCrypto::fs_SignMessage(Message, CPublicCrypto::fs_ConvertToDer_PrivateKey(_Params.m_PostQuantumSigner.m_PrivateKey)).f_ToInsecure();
			}

			co_return Result;
		}
	}

	// Pass an absolute path and a matching PEM key and certificate. Keep the functor alive until the call completes.
	// In manifest mode the classical signature covers length-prefixed files in manifest order, then the length-prefixed manifest.
	// Each length is a little-endian 64-bit byte count.
	// In detached mode the classical signature covers just the file bytes.
	// A nonempty post-quantum certificate enables the additional signature in either format.
	auto fg_SignFiles
		(
			NStr::CStr &&_FilePath
			, NContainer::CSecureByteVector &&_PrivateKey
			, NContainer::CByteVector &&_Certificate
			, EDigestType _Digest
			, CTimestampOptions &&_TimestampOptions
			, ESignatureFormat _Format
			, CPostQuantumSigner &&_PostQuantumSigner
		)
		-> NConcurrency::TCActorFunctor<NConcurrency::TCFuture<NEncoding::CEJsonSorted> ()>
	{
		NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>> pAborted = fg_Construct(false);

		return NConcurrency::g_ActorFunctor
			(
				NConcurrency::g_ActorSubscription(NConcurrency::fg_DirectCallActor()) / [pAborted] -> NConcurrency::TCFuture<void>
				{
					pAborted->f_Exchange(true);
					co_return {};
				}
			)
			/
			[
				FilePath = fg_Move(_FilePath)
				, PrivateKey = fg_Move(_PrivateKey)
				, Certificate = fg_Move(_Certificate)
				, _Digest
				, TimestampOptions = fg_Move(_TimestampOptions)
				, _Format
				, PostQuantumSigner = fg_Move(_PostQuantumSigner)
				, pAborted
			]
			() mutable -> NConcurrency::TCFuture<NEncoding::CEJsonSorted>
			{
				if (!NFile::CFile::fs_IsPathAbsolute(FilePath))
					co_return DMibErrorInstance("Specify an absolute path to sign");

				// Manifest paths must be relative to the same expanded root used by the file search.
				FilePath = NFile::CFile::fs_GetExpandedPath(FilePath);

				CSignParams SignParams;
				{
					auto BlockingActor = NConcurrency::fg_BlockingActor();
					SignParams = co_await
						(
							NConcurrency::g_Dispatch(BlockingActor) / [FilePath, pAborted]() mutable
							{
								CSignParams SignParams;
								SignParams.m_pAborted = pAborted;

								auto Attributes = NFile::CFile::fs_GetAttributesOnLink(FilePath);
								if (Attributes & NFile::EFileAttrib_Link)
									DMibError("'{}' is a link. Specify its target to sign the target contents."_f << FilePath);

								SignParams.m_bInputIsDirectory = (Attributes & NFile::EFileAttrib_Directory) != 0;

								SignParams.m_Manifest = fg_GetManifest
									(
										FilePath
										, SignParams.m_bInputIsDirectory
										, [&]
										{
											if (pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
												DMibError("Signing cancelled");
										}
									)
								;

								SignParams.m_RootPath = FilePath;

								return SignParams;
							}
						)
					;
				}

				EDigestType DigestType = _Digest;
				if (DigestType == EDigestType_Automatic)
					DigestType = EDigestType_SHA512;

				if (DigestType != EDigestType_SHA256 && DigestType != EDigestType_SHA384 && DigestType != EDigestType_SHA512)
					co_return DMibErrorInstanceCryptography("Unsupported signing digest algorithm {}"_f << (int32)DigestType);

				if (_Format == ESignatureFormat::mc_Detached)
				{
					if (SignParams.m_Manifest.m_Files.f_GetLen() != 1 || SignParams.m_bInputIsDirectory || !SignParams.m_Manifest.m_Files.f_FindSmallest()->f_IsFile())
						co_return DMibErrorInstance("Detached signing requires a single regular file");

					if (DigestType != EDigestType_SHA512)
						co_return DMibErrorInstance("Detached signing requires SHA-512");

					if (TimestampOptions.m_TimestampURLs.f_IsEmpty())
						co_return DMibErrorInstance("Configure a timestamp server for detached signing");
				}

				SignParams.m_Format = _Format;

				SignParams.m_DigestType = DigestType;
				SignParams.m_PrivateKey = fg_Move(PrivateKey);
				SignParams.m_Certificate = fg_Move(Certificate);
				SignParams.m_PostQuantumSigner = fg_Move(PostQuantumSigner);
				SignParams.m_TimestampURLs = fg_Move(TimestampOptions.m_TimestampURLs);
				SignParams.m_TimestampTrustedCAs = fg_Move(TimestampOptions.m_TimestampTrustedCACertificates);

				co_return co_await fg_SignDetachedAsync(fg_Move(SignParams));
			}
		;
	}

	namespace
	{
		using namespace NStr;

		EDigestType fg_DigestTypeFromStr(NStr::CStr const &_DigestStr)
		{
			if (_DigestStr == "SHA512")
				return EDigestType_SHA512;
			if (_DigestStr == "SHA384")
				return EDigestType_SHA384;
			if (_DigestStr == "SHA256")
				return EDigestType_SHA256;

			return EDigestType_Automatic;
		}

		struct CChainPolicy
		{
			NContainer::TCVector<CPublicKeySetting> m_SigningCertificate; // Empty leaves key types unrestricted.
			NContainer::TCVector<CPublicKeySetting> m_Issuers;            // Empty leaves key types unrestricted.
			bool m_bIssuedByRoot = false;                                 // The verified chain must contain just the signer and its issuer.
			bool m_bRequireKeyUsage = false;                              // Require both usage extensions on the signer. Always check extensions that are present.
		};

		void fg_CheckChain(STACK_OF(X509) * _pChain, CChainPolicy const &_Policy)
		{
			umint nCertificates = sk_X509_num(_pChain);

			if (_Policy.m_bIssuedByRoot && nCertificates != 2)
				DMibErrorCryptography("A trusted root must issue the post-quantum signing certificate directly");

			for (umint iCertificate = 0; iCertificate < nCertificates; ++iCertificate)
			{
				auto &Allowed = iCertificate == 0 ? _Policy.m_SigningCertificate : _Policy.m_Issuers;
				if (Allowed.f_IsEmpty())
					continue;

				EVP_PKEY *pKey = X509_get0_pubkey(sk_X509_value(_pChain, iCertificate));
				if (!pKey || !NBoringSSL::fg_KeyMatchesAllowedSetting(pKey, Allowed))
					DMibErrorCryptography(iCertificate == 0 ? "Cannot confirm the signing key is allowed" : "Cannot confirm the issuer key is allowed");
			}
		}

		// An invalid _Time leaves the verification time at its default, the current time.
		auto fg_VerifyCertificateAndExtractPublicKey
			(
				NContainer::CByteVector const &_CertificateData
				, NContainer::TCVector<NContainer::CByteVector> const &_TrustedCACertificates
				, NTime::CTime const &_Time
				, CChainPolicy const &_Policy
			)
			-> NContainer::CByteVector
		{
			using namespace NBoringSSL;

			X509 *pCert = fg_LoadCertificate(_CertificateData);
			auto CleanupCert = g_OnScopeExit / [&]
				{
					X509_free(pCert);
				}
			;

			X509_STORE *pStore = X509_STORE_new();
			if (!pStore)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot create the trust store for file signatures"));

			auto CleanupStore = g_OnScopeExit / [&]
				{
					X509_STORE_free(pStore);
				}
			;

			for (auto const &AuthorityCertData : _TrustedCACertificates)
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
						DMibErrorCryptography(fg_GetExceptionStr("Cannot add a certificate to the file signing trust store"));
				}
			}

			X509_STORE_CTX *pCtx = X509_STORE_CTX_new();
			if (!pCtx)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot allocate a signing certificate verification context"));

			auto CleanupCtx = g_OnScopeExit / [&]
				{
					X509_STORE_CTX_free(pCtx);
				}
			;

			ERR_clear_error();
			if (X509_STORE_CTX_init(pCtx, pStore, pCert, nullptr) != 1)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot initialize signing certificate verification"));

			// The classical chain may end at a trusted intermediate or at the signing certificate itself.
			X509_STORE_CTX_set_flags(pCtx, X509_V_FLAG_PARTIAL_CHAIN);

			if (_Time.f_IsValid())
				X509_STORE_CTX_set_time(pCtx, 0, static_cast<time_t>(NTime::CTimeConvert(_Time).f_UnixSeconds()));

			ERR_clear_error();
			int VerifyResult = X509_verify_cert(pCtx);
			if (VerifyResult != 1)
			{
				int nError = X509_STORE_CTX_get_error(pCtx);
				NStr::CStr ErrorStr = X509_verify_cert_error_string(nError);
				DMibErrorCryptography("Certificate chain check failed: {}"_f << ErrorStr);
			}

			fg_CheckChain(X509_STORE_CTX_get0_chain(pCtx), _Policy);

			if (_Policy.m_bRequireKeyUsage && (X509_get_ext_by_NID(pCert, NID_key_usage, -1) < 0 || X509_get_ext_by_NID(pCert, NID_ext_key_usage, -1) < 0))
				DMibErrorCryptography("The signing certificate must include both keyUsage and extendedKeyUsage");

			if (!(X509_get_key_usage(pCert) & X509v3_KU_DIGITAL_SIGNATURE) || !(X509_get_extended_key_usage(pCert) & XKU_CODE_SIGN))
				DMibErrorCryptography("Could not confirm that the certificate permits code signing");

			EVP_PKEY *pPublicKey = X509_get_pubkey(pCert);
			if (!pPublicKey)
				DMibErrorCryptography(fg_GetExceptionStr("Cannot read the public key from the signing certificate"));

			auto CleanupKey = g_OnScopeExit / [&]
				{
					EVP_PKEY_free(pPublicKey);
				}
			;

			return fg_ConvertPublicKeyToDER(pPublicKey).f_ToInsecure();
		}

		auto fg_VerifyClassicalCertificate
			(
				NContainer::CByteVector const &_Certificate
				, NContainer::TCVector<NContainer::CByteVector> const &_TrustedCACertificates
				, CVerifyOptions const &_VerifyOptions
				, NTime::CTime const &_Time
			)
			-> NContainer::CByteVector
		{
			return fg_VerifyCertificateAndExtractPublicKey
				(
					_Certificate
					, _TrustedCACertificates
					, _Time
					,
					{
						.m_SigningCertificate = _VerifyOptions.m_AllowedKeyTypes
						, .m_Issuers = _VerifyOptions.m_AllowedKeyTypes
						, .m_bRequireKeyUsage = fg_IsSet(_VerifyOptions.m_Flags, EVerifyFlag::mc_RequireKeyUsage)
					}
				)
			;
		}

		NContainer::CByteVector fg_VerifyPostQuantumCertificate(NContainer::CByteVector const &_Certificate, CVerifyOptions const &_VerifyOptions, NTime::CTime const &_Time)
		{
			return fg_VerifyCertificateAndExtractPublicKey
				(
					_Certificate
					, _VerifyOptions.m_PostQuantumTrustedCACertificates
					, _Time
					,
					{
						.m_SigningCertificate = {CPublicKeySettings_MlDsa_87{}}
						, .m_Issuers = {CPublicKeySettings_SlhDsa_Shake_256f{}}
						, .m_bIssuedByRoot = true
						, .m_bRequireKeyUsage = true
					}
				)
			;
		}

		struct CVerifyParams
		{
			NStr::CStr m_RootPath;
			NFile::CDirectoryManifest m_ExpectedManifest;
			NFile::CDirectoryManifest m_ActualManifest;
			NContainer::CByteVector m_PublicKey;
			NContainer::CByteVector m_Signature;
			EDigestType m_DigestType = EDigestType_Automatic;
			int64 m_ExpectedMessageLength = 0;
			NContainer::CByteVector m_Certificate;
			NContainer::CByteVector m_TimestampToken;
			NContainer::CByteVector m_PostQuantumPublicKey; // Empty skips post-quantum verification.
			NContainer::CByteVector m_PostQuantumSignature;
			NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>> m_pAborted;
		};

		NFile::EFileAttrib fg_CheckedAttributes(NFile::EFileAttrib _Attributes)
		{
			// Compare links by link type and target even when the file system also reports a file or directory bit.
			if (_Attributes & NFile::EFileAttrib_Link)
				return NFile::EFileAttrib_Link;

			return (_Attributes & (NFile::EFileAttrib_Directory | NFile::EFileAttrib_File));
		}

		// Windows can infer execute bits for data files from access rights. These bits can appear on the file
		// when verifying on Windows or in the manifest when signing on Windows.
		bool fg_BecameExecutable(NFile::EFileAttrib _Signed, NFile::EFileAttrib _Actual)
		{
			constexpr auto c_Execute = NFile::EFileAttrib_UserExecute | NFile::EFileAttrib_GroupExecute | NFile::EFileAttrib_EveryoneExecute;

			return (NFile::CFile::fs_GetSupportedAttributes() & NFile::EFileAttrib_Executable) && (_Actual & c_Execute) && !(_Signed & c_Execute);
		}

		NStr::CStr fg_RelativePathName(NStr::CStr const &_String)
		{
			if (_String.f_IsEmpty())
				return NStr::gc_Str<"file">.m_Str;

			return _String;
		}

		NConcurrency::TCFuture<void> fg_VerifyDetachedAsync(CVerifyParams _Params)
		{
			co_await NConcurrency::fg_ContinueRunningOnActor(NConcurrency::fg_ConcurrentActorHighCPU());

			auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not verify the signed input");

			using namespace NBoringSSL;

			for (auto const &ExpectedEntry : _Params.m_ExpectedManifest.m_Files)
			{
				auto const &RelativePath = _Params.m_ExpectedManifest.m_Files.fs_GetKey(ExpectedEntry);
				auto const *pActualEntry = _Params.m_ActualManifest.m_Files.f_FindEqual(RelativePath);

				if (!pActualEntry)
					co_return DMibErrorInstance("Missing signed entry: {}"_f << fg_RelativePathName(RelativePath));

				if (fg_CheckedAttributes(ExpectedEntry.m_Attributes) != fg_CheckedAttributes(pActualEntry->m_Attributes))
					co_return DMibErrorInstance("The entry type differs from the signed manifest for {}"_f << fg_RelativePathName(RelativePath));

				if (ExpectedEntry.f_IsFile())
				{
					if (ExpectedEntry.m_Length != pActualEntry->m_Length)
						co_return DMibErrorInstance("Size differs from the signed manifest for {}"_f << fg_RelativePathName(RelativePath));

					if (fg_BecameExecutable(ExpectedEntry.m_Attributes, pActualEntry->m_Attributes))
						co_return DMibErrorInstance("Executable now, but not in the signed manifest: {}"_f << fg_RelativePathName(RelativePath));
				}
				else if (ExpectedEntry.f_IsLink())
				{
					if (ExpectedEntry.m_SymlinkData != pActualEntry->m_SymlinkData)
						co_return DMibErrorInstance("Link target differs from the signed manifest for {}"_f << fg_RelativePathName(RelativePath));
				}
			}

			for (auto const &ActualEntry : _Params.m_ActualManifest.m_Files)
			{
				auto const &RelativePath = _Params.m_ActualManifest.m_Files.fs_GetKey(ActualEntry);
				auto const *pExpectedEntry = _Params.m_ExpectedManifest.m_Files.f_FindEqual(RelativePath);

				if (!pExpectedEntry)
					co_return DMibErrorInstance("Entry absent from the signed manifest: {}"_f << fg_RelativePathName(RelativePath));
			}

			auto pKey = fg_LoadPublicKeyFromDER(_Params.m_PublicKey.f_ToSecure());
			auto CleanupKey = g_OnScopeExit / [&]
				{
					if (pKey)
						EVP_PKEY_free(pKey);
				}
			;

			auto pDigest = fg_GetDigest(_Params.m_DigestType, pKey);

			ERR_clear_error();
			auto pCtx = EVP_MD_CTX_create();
			if (!pCtx)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot allocate a signature verification context"));

			auto CleanupCtx = g_OnScopeExit / [&]
				{
					EVP_MD_CTX_destroy(pCtx);
				}
			;

			ERR_clear_error();
			if (EVP_DigestVerifyInit(pCtx, nullptr, pDigest, nullptr, pKey) != 1)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot initialize signature verification"));

			uint64 MessageLength = 0;
			bool bPostQuantum = !_Params.m_PostQuantumPublicKey.f_IsEmpty();
			CHash_SHA512 ContentHash;

			auto fAddToDigest = [&](void const *_pData, umint _Len)
				{
					if (!_Len)
						return;

					MessageLength += _Len;

					if (bPostQuantum)
						ContentHash.f_AddData(_pData, _Len);

					ERR_clear_error();
					if (EVP_DigestVerifyUpdate(pCtx, _pData, _Len) != 1)
						DMibErrorCryptography(fg_GetExceptionStr("Cannot update the digest for signature verification"));
				}
			;

			auto fAddUInt64 = [&](uint64 _Value)
				{
					auto ValueLE = NMib::fg_ByteSwapLE(_Value);
					fAddToDigest(&ValueLE, sizeof(ValueLE));
				}
			;

			auto fAddString = [&](NStr::CStr const &_String)
				{
					fAddUInt64(uint64(_String.f_GetLen()));
					fAddToDigest(_String.f_GetStr(), _String.f_GetLen());
				}
			;

			for (auto const &ExpectedEntry : _Params.m_ExpectedManifest.m_Files)
			{
				if (_Params.m_pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
					co_return DMibErrorInstance("Signature verification cancelled");

				auto &FileName = ExpectedEntry.f_GetFileName();

				if (ExpectedEntry.f_IsFile())
				{
					fAddUInt64(ExpectedEntry.m_Length);

					auto FileGenerator = NFile::fg_ReadFileGenerator(NFile::CReadFileGeneratorParams{.m_Path = _Params.m_RootPath / FileName});

					for (auto iChunk = co_await fg_Move(FileGenerator).f_GetPipelinedIterator(); iChunk; co_await ++iChunk)
					{
						if (_Params.m_pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
							co_return DMibErrorInstance("Signature verification cancelled");

						auto const &Chunk = *iChunk;
						fAddToDigest(Chunk.f_GetArray(), Chunk.f_GetLen());
					}
				}
			}

			auto ManifestJson = _Params.m_ExpectedManifest.f_ToJson();
			auto ManifestJsonStr = ManifestJson.f_ToString(nullptr);
			fAddString(ManifestJsonStr);

			if (MessageLength != uint64(_Params.m_ExpectedMessageLength))
				co_return DMibErrorInstance("Expected {} signed bytes but read {}"_f << _Params.m_ExpectedMessageLength << MessageLength);

			ERR_clear_error();
			int nResult = EVP_DigestVerifyFinal(pCtx, _Params.m_Signature.f_GetArray(), _Params.m_Signature.f_GetLen());
			if (nResult & ~0x01)
				co_return DMibErrorInstanceCryptography(fg_GetExceptionStr("Cannot complete signature verification"));

			if (nResult != 1)
				co_return DMibErrorInstance("Manifest signature verification failed");

			if (bPostQuantum)
			{
				auto Message = fg_GetPostQuantumMessage(ESignatureFormat::mc_Manifest, ContentHash.f_GetDigest(), _Params.m_Certificate, _Params.m_Signature, _Params.m_TimestampToken);
				if (!CPublicCrypto::fs_VerifySignature(Message, _Params.m_PostQuantumPublicKey.f_ToSecure(), _Params.m_PostQuantumSignature.f_ToSecure()))
					co_return DMibErrorInstance("Post-quantum signature verification failed");
			}

			co_return {};
		}
	}

	namespace
	{
		NContainer::CByteVector fg_FindPostQuantumCertificate(NEncoding::CEJsonSorted const &_PostQuantum, NContainer::TCVector<NContainer::CByteVector> const &_Certificates)
		{
			auto const *pCertificate = _PostQuantum.f_GetMember("Certificate");
			auto const *pDigest = _PostQuantum.f_GetMember("CertificateDigest");
			if (!pCertificate == !pDigest)
				DMibError("Supply either PostQuantum.Certificate or PostQuantum.CertificateDigest, never both");

			if (pCertificate)
			{
				if (!pCertificate->f_IsBinary())
					DMibError("PostQuantum.Certificate must contain binary data");

				return pCertificate->f_Binary();
			}

			if (!pDigest->f_IsBinary())
				DMibError("PostQuantum.CertificateDigest must contain binary data");

			for (auto const &Certificate : _Certificates)
			{
				if (fg_GetSHA512(Certificate) == pDigest->f_Binary())
					return Certificate;
			}

			DMibError("No supplied certificate matches PostQuantum.CertificateDigest");
		}
	}

	// Throws if verification fails. Bootstrap requires a timestamp over the SHA-512 digest of the classical signature,
	// even when mc_RequireTimestamp is clear. Supply the post-quantum certificate in _Signature.
	// Detached verification ignores m_PostQuantumCertificates.
	void fg_VerifyDetachedSignature
		(
			NContainer::CByteVector const &_Content
			, CDetachedSignature const &_Signature
			, NContainer::TCVector<NContainer::CByteVector> const &_TrustedCACertificates
			, CVerifyOptions const &_VerifyOptions
		)
	{
		if (_Signature.m_TimestampToken.f_IsEmpty())
			DMibErrorCryptography("The detached signature has no timestamp");

		if (fg_ParseTimestampToken(_Signature.m_TimestampToken).m_MessageImprintAlgorithm != EDigestType_SHA512)
			DMibErrorCryptography("The timestamp must cover the SHA-512 digest of the classical signature");

		auto SignTime = fg_VerifySignatureTimestamp(_Signature.m_TimestampToken, _Signature.m_Signature, _VerifyOptions.m_TimestampTrustedCACertificates);

		auto PublicKey = fg_VerifyClassicalCertificate(_Signature.m_Certificate, _TrustedCACertificates, _VerifyOptions, SignTime);
		if (!CPublicCrypto::fs_VerifySignature(_Content.f_ToSecure(), PublicKey.f_ToSecure(), _Signature.m_Signature.f_ToSecure(), EDigestType_SHA512))
			DMibErrorCryptography("Detached signature verification failed");

		bool bHasPostQuantum = !_Signature.m_PostQuantumSignature.f_IsEmpty() || !_Signature.m_PostQuantumCertificate.f_IsEmpty();
		bool bHasRoots = !_VerifyOptions.m_PostQuantumTrustedCACertificates.f_IsEmpty();
		if (fg_IsSet(_VerifyOptions.m_Flags, EVerifyFlag::mc_RequirePostQuantum))
		{
			if (!bHasRoots)
				DMibErrorCryptography("Post-quantum verification requires a trusted SLH-DSA-SHAKE-256f root");

			if (!bHasPostQuantum)
				DMibErrorCryptography("The required post-quantum signature is missing");
		}

		if (!bHasPostQuantum || !bHasRoots)
			return;

		auto PostQuantumPublicKey = fg_VerifyPostQuantumCertificate(_Signature.m_PostQuantumCertificate, _VerifyOptions, SignTime);
		auto Message = fg_GetPostQuantumMessage
			(
				ESignatureFormat::mc_Detached
				, CHash_SHA512::fs_DigestFromData(_Content)
				, _Signature.m_Certificate
				, _Signature.m_Signature
				, _Signature.m_TimestampToken
			)
		;
		if (!CPublicCrypto::fs_VerifySignature(Message, PostQuantumPublicKey.f_ToSecure(), _Signature.m_PostQuantumSignature.f_ToSecure()))
			DMibErrorCryptography("Post-quantum signature verification failed");
	}

	// Returns the embedded certificate and replaces PostQuantum.Certificate with its binary SHA-512 digest in CertificateDigest.
	// Supply the returned bytes in CVerifyOptions::m_PostQuantumCertificates to verify signatures that share this certificate.
	NContainer::CByteVector fg_ExtractPostQuantumCertificate(NEncoding::CEJsonSorted &o_SignatureJson)
	{
		auto *pPostQuantum = o_SignatureJson.f_GetMember("PostQuantum");
		auto *pCertificate = pPostQuantum && pPostQuantum->f_IsObject() ? pPostQuantum->f_GetMember("Certificate") : nullptr;
		if (!pCertificate || !pCertificate->f_IsBinary())
			DMibError("Expected an embedded binary certificate in PostQuantum.Certificate");

		NContainer::CByteVector Certificate = pCertificate->f_Binary();
		(*pPostQuantum)["CertificateDigest"] = fg_GetSHA512(Certificate);
		pPostQuantum->f_RemoveMember("Certificate");

		return Certificate;
	}

	// Supply the absolute path, the manifest signature and the certificates trusted for code signing.
	// When mc_RequirePostQuantum is clear, supplying post-quantum roots still enables verification of a present signature.
	// A present timestamp must verify even when mc_RequireTimestamp is clear.
	auto fg_VerifyFiles
		(
			NStr::CStr &&_FilePath
			, NEncoding::CEJsonSorted &&_SignatureJson
			, NContainer::TCVector<NContainer::CByteVector> &&_TrustedCACertificates
			, CVerifyOptions &&_VerifyOptions
		)
		-> NConcurrency::TCActorFunctor<NConcurrency::TCFuture<void> ()>
	{
		NStorage::TCSharedPointer<NAtomic::TCAtomic<bool>> pAborted = fg_Construct(false);

		return NConcurrency::g_ActorFunctor
			(
				NConcurrency::g_ActorSubscription(NConcurrency::fg_DirectCallActor()) / [pAborted] -> NConcurrency::TCFuture<void>
				{
					pAborted->f_Exchange(true);
					co_return {};
				}
			)
			/
			[
				FilePath = fg_Move(_FilePath)
				, SignatureJson = fg_Move(_SignatureJson)
				, TrustedCACertificates = fg_Move(_TrustedCACertificates)
				, VerifyOptions = fg_Move(_VerifyOptions)
				, pAborted
			]
			() mutable -> NConcurrency::TCFuture<void>
			{
				using namespace NStr;

				auto const *pDigestAlgorithm = SignatureJson.f_GetMember("DigestAlgorithm");
				if (!pDigestAlgorithm || !pDigestAlgorithm->f_IsString())
					co_return DMibErrorInstance("The signature must contain a DigestAlgorithm string");

				auto const *pInputType = SignatureJson.f_GetMember("InputType");
				if (!pInputType || !pInputType->f_IsString())
					co_return DMibErrorInstance("The signature must contain an InputType string");

				auto const *pManifestJson = SignatureJson.f_GetMember("Manifest");
				if (!pManifestJson)
					co_return DMibErrorInstance("The signature has no Manifest");

				auto const *pSignature = SignatureJson.f_GetMember("Signature");
				if (!pSignature || !pSignature->f_IsBinary())
					co_return DMibErrorInstance("The Signature field must contain binary data");

				auto const *pMessageLength = SignatureJson.f_GetMember("MessageLength");
				if (!pMessageLength || !pMessageLength->f_IsInteger())
					co_return DMibErrorInstance("The signature must contain an integer MessageLength");

				auto const *pCertificate = SignatureJson.f_GetMember("Certificate");
				if (!pCertificate || !pCertificate->f_IsBinary())
					co_return DMibErrorInstance("The Certificate field must contain binary data");

				auto const *pTimestampToken = SignatureJson.f_GetMember("TimestampToken");
				bool bHasTimestamp = pTimestampToken != nullptr;

				if (bHasTimestamp && (!pTimestampToken->f_IsBinary() || pTimestampToken->f_Binary().f_IsEmpty()))
					co_return DMibErrorInstance("TimestampToken must contain nonempty binary data");

				if (fg_IsSet(VerifyOptions.m_Flags, EVerifyFlag::mc_RequireTimestamp) && !bHasTimestamp)
					co_return DMibErrorInstance("The signature lacks the required timestamp");

				auto const *pPostQuantum = SignatureJson.f_GetMember("PostQuantum");
				if (fg_IsSet(VerifyOptions.m_Flags, EVerifyFlag::mc_RequirePostQuantum))
				{
					if (VerifyOptions.m_PostQuantumTrustedCACertificates.f_IsEmpty())
						co_return DMibErrorInstance("Post-quantum verification requires a trusted SLH-DSA-SHAKE-256f root");

					if (!pPostQuantum)
						co_return DMibErrorInstance("The required PostQuantum field is missing");
				}

				// Only a verified timestamp can supply the time for checking the signing certificate.
				NTime::CTime SignTime;
				if (bHasTimestamp)
				{
					auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not verify the signature timestamp");
					SignTime = fg_VerifySignatureTimestamp(pTimestampToken->f_Binary(), pSignature->f_Binary(), VerifyOptions.m_TimestampTrustedCACertificates);
				}

				NContainer::CByteVector PublicKey;
				{
					auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not verify the signing certificate");
					PublicKey = fg_VerifyClassicalCertificate(pCertificate->f_Binary(), TrustedCACertificates, VerifyOptions, SignTime);
				}

				NContainer::CByteVector PostQuantumPublicKey;
				NContainer::CByteVector PostQuantumSignature;
				if (pPostQuantum && !VerifyOptions.m_PostQuantumTrustedCACertificates.f_IsEmpty())
				{
					auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Could not verify the post-quantum signing certificate");

					if (!pPostQuantum->f_IsObject())
						DMibError("PostQuantum must be an object");

					auto const *pPostQuantumSignature = pPostQuantum->f_GetMember("Signature");
					if (!pPostQuantumSignature || !pPostQuantumSignature->f_IsBinary())
						DMibError("PostQuantum.Signature must contain binary data");
					PostQuantumSignature = pPostQuantumSignature->f_Binary();

					PostQuantumPublicKey = fg_VerifyPostQuantumCertificate(fg_FindPostQuantumCertificate(*pPostQuantum, VerifyOptions.m_PostQuantumCertificates), VerifyOptions, SignTime);
				}

				EDigestType DigestType = fg_DigestTypeFromStr(pDigestAlgorithm->f_String());
				if (DigestType == EDigestType_Automatic)
					co_return DMibErrorInstance("Unsupported DigestAlgorithm '{}'"_f << pDigestAlgorithm->f_String());

				bool bIsDirectory = pInputType->f_String() == "Directory";
				if (!bIsDirectory && pInputType->f_String() != "File")
					co_return DMibErrorInstance("Expected InputType File or Directory, got '{}'"_f << pInputType->f_String());

				if (!NFile::CFile::fs_IsPathAbsolute(FilePath))
					co_return DMibErrorInstance("Specify an absolute path to verify");

				FilePath = NFile::CFile::fs_GetExpandedPath(FilePath);

				CVerifyParams VerifyParams;
				{
					auto BlockingActor = NConcurrency::fg_BlockingActor();
					VerifyParams = co_await
						(
							NConcurrency::g_Dispatch(BlockingActor) / [FilePath, ManifestJson = *pManifestJson, bIsDirectory, pAborted]() mutable
							{
								CVerifyParams VerifyParams;
								VerifyParams.m_pAborted = pAborted;

								VerifyParams.m_ExpectedManifest = NFile::CDirectoryManifest::fs_FromJson(ManifestJson);

								auto Attributes = NFile::CFile::fs_GetAttributesOnLink(FilePath);
								if (Attributes & NFile::EFileAttrib_Link)
									DMibError("'{}' is a link. Specify its target to verify the target contents."_f << FilePath);

								bool bActualIsDirectory = (Attributes & NFile::EFileAttrib_Directory) != 0;

								if (bIsDirectory != bActualIsDirectory)
									DMibError("Expected InputType {}, found {}"_f << (bIsDirectory ? "Directory" : "File") << (bActualIsDirectory ? "Directory" : "File"));

								VerifyParams.m_ActualManifest = fg_GetManifest
									(
										FilePath
										, bActualIsDirectory
										, [&]
										{
											if (pAborted->f_Load(NAtomic::gc_MemoryOrder_Relaxed))
												DMibError("Signature verification cancelled");
										}
									)
								;

								VerifyParams.m_RootPath = FilePath;

								return VerifyParams;
							}
						)
					;
				}

				VerifyParams.m_DigestType = DigestType;
				VerifyParams.m_PublicKey = fg_Move(PublicKey);
				VerifyParams.m_Signature = pSignature->f_Binary();
				VerifyParams.m_ExpectedMessageLength = pMessageLength->f_Integer();
				VerifyParams.m_Certificate = pCertificate->f_Binary();
				if (bHasTimestamp)
					VerifyParams.m_TimestampToken = pTimestampToken->f_Binary();
				VerifyParams.m_PostQuantumPublicKey = fg_Move(PostQuantumPublicKey);
				VerifyParams.m_PostQuantumSignature = fg_Move(PostQuantumSignature);

				co_return co_await fg_VerifyDetachedAsync(fg_Move(VerifyParams));
			}
		;
	}
}
