// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include <Mib/Core/Core>
#include <Mib/Test/Exception>
#include <Mib/Cryptography/Certificate>
#include <Mib/Cryptography/PublicCrypto>
#include <Mib/Cryptography/Timestamp>
#include "../Source/Malterlib_Cryptography_SignFiles.h"
#include "../Source/Malterlib_Cryptography_BoringSSL.h"
#include <Mib/File/File>
#include <Mib/Encoding/EJson>

using namespace NMib;
using namespace NMib::NStr;
using namespace NMib::NContainer;
using namespace NMib::NCryptography;
using namespace NMib::NFile;

struct CSignFiles_Tests : public NMib::NTest::CTest
{
	struct CPostQuantumChain
	{
		CByteVector m_Root;
		CSecureByteVector m_RootKey;
		CPostQuantumSigner m_Signer;
	};

	static void fs_SetupTestPath(CStr const &_RootDirectory);
	static CPostQuantumSigner fs_IssueSigner(CByteVector const &_Root, CSecureByteVector const &_RootKey, CPublicKeySetting const &_KeySetting, int32 _Days = 365, bool _bCodeSigning = true);
	static CPostQuantumChain fs_CreatePostQuantumChain();
	void f_DoTests();
};

void CSignFiles_Tests::fs_SetupTestPath(CStr const &_RootDirectory)
{
	if (CFile::fs_FileExists(_RootDirectory))
		CFile::fs_DeleteDirectoryRecursive(_RootDirectory);

	CFile::fs_CreateDirectory(_RootDirectory);
	fg_TestAddCleanupPath(_RootDirectory);
}

CPostQuantumSigner CSignFiles_Tests::fs_IssueSigner(CByteVector const &_Root, CSecureByteVector const &_RootKey, CPublicKeySetting const &_KeySetting, int32 _Days, bool _bCodeSigning)
{
	CCertificateOptions Options;
	Options.m_CommonName = "Test Post-Quantum Signing";
	Options.m_KeySetting = _KeySetting;
	Options.f_AddExtension_BasicConstraints(false);
	Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
	Options.f_AddExtension_ExtendedKeyUsage(_bCodeSigning ? EExtendedKeyUsage_CodeSigning : EExtendedKeyUsage_ServerAuth);

	CPostQuantumSigner Signer;
	CByteVector Request;
	CCertificate::fs_GenerateClientCertificateRequest(Options, Request, Signer.m_PrivateKey);

	CCertificateSignOptions SignOptions;
	SignOptions.m_Days = _Days;
	SignOptions.m_Serial = 2; // Keep the signing certificate serial distinct from the root's serial number (1).
	CCertificate::fs_SignClientCertificate(_Root, _RootKey, Request, Signer.m_Certificate, SignOptions);

	return Signer;
}

auto CSignFiles_Tests::fs_CreatePostQuantumChain() -> CPostQuantumChain
{
	CCertificateOptions Options;
	Options.m_CommonName = "Test Post-Quantum Root";
	Options.m_KeySetting = CPublicKeySettings_SlhDsa_Shake_256f{};
	Options.f_MakeCA();

	CCertificateSignOptions SignOptions;
	SignOptions.m_bUnsigned = true;
	SignOptions.f_AddExtension_SubjectKeyIdentifier();

	CPostQuantumChain Chain;
	CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Chain.m_Root, Chain.m_RootKey, SignOptions);
	Chain.m_Signer = fs_IssueSigner(Chain.m_Root, Chain.m_RootKey, CPublicKeySettings_MlDsa_87{});

	return Chain;
}

void CSignFiles_Tests::f_DoTests()
{
	DMibTestSuite("Sign and Verify Single File") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_SingleFile";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestSignFile.txt";
		CStr TestContent = "This is a test file for code signing.\nIt has multiple lines.\n";
		CFile::fs_WriteStringToFile(TestFilePath, TestContent);

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpectTrue(SignatureJson.f_GetMember("DigestAlgorithm") != nullptr);
		DMibExpectTrue(SignatureJson.f_GetMember("InputType") != nullptr);
		DMibExpectTrue(SignatureJson.f_GetMember("Manifest") != nullptr);
		DMibExpectTrue(SignatureJson.f_GetMember("Signature") != nullptr);
		DMibExpectTrue(SignatureJson.f_GetMember("Certificate") != nullptr);
		DMibExpectTrue(SignatureJson.f_GetMember("MessageLength") != nullptr);

		DMibExpect(SignatureJson["InputType"].f_String(), ==, "File");

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto Result = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(Result);

		co_return {};
	};

	DMibTestSuite("Sign and Verify Directory") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_Directory";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "TestSignDir";
		CFile::fs_CreateDirectory(TestDirPath);

		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1");
		CFile::fs_WriteStringToFile(TestDirPath / "File2.txt", "Content of file 2");
		CFile::fs_CreateDirectory(TestDirPath / "SubDir");
		CFile::fs_WriteStringToFile(TestDirPath / "SubDir" / "File3.txt", "Content of file 3");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA384);
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpect(SignatureJson["InputType"].f_String(), ==, "Directory");
		DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA384");

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto Result = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(Result);

		for (auto &Path : TCVector<CStr>{RootPath + "//TestSignDir", RootPath + "/Other/../TestSignDir"})
		{
			DMibTestPath(Path);
			auto fVerifyPath = fg_VerifyFiles(fg_TempCopy(Path), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto PathResult = co_await fVerifyPath().f_Wrap();
			DMibExpectNoException(PathResult.f_Access());
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with Modified File") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_ModifiedFile";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestTamperFile.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Original content");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		{
			CFile::fs_WriteStringToFile(TestFilePath, "Modified content");
			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Manifest signature verification failed"));
		}

		{
			CFile::fs_WriteStringToFile(TestFilePath, "Original content 2");
			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Size differs from the signed manifest for file"));
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with different types") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_DifferentTypes";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestTamperFile.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Original content");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		{
			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(RootPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Expected InputType File, found Directory"));
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with Modified Directory") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_ModifiedDirectory";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "TestSignDir";
		CFile::fs_CreateDirectory(TestDirPath);

		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1");
		CFile::fs_WriteStringToFile(TestDirPath / "File2.txt", "Content of file 2");
		CFile::fs_CreateDirectory(TestDirPath / "SubDir");
		CFile::fs_WriteStringToFile(TestDirPath / "SubDir" / "File3.txt", "Content of file 3");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA384);
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpect(SignatureJson["InputType"].f_String(), ==, "Directory");
		DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA384");

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		{
			CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 3");
			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Manifest signature verification failed"));
		}

		{
			CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1 appended");
			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Size differs from the signed manifest for File1.txt"));
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with File Made Executable") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_MadeExecutable";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		constexpr EFileAttrib c_Data = EFileAttrib_UserRead | EFileAttrib_UserWrite | EFileAttrib_UnixAttributesValid;
		constexpr EFileAttrib c_Program = c_Data | EFileAttrib_UserExecute;

		CStr TestDirPath = RootPath / "TestSignDir";
		CStr DataPath = TestDirPath / "Data";
		CStr ProgramPath = TestDirPath / "Program";
		CFile::fs_CreateDirectory(TestDirPath);
		CFile::fs_WriteStringToFile(DataPath, "Data");
		CFile::fs_WriteStringToFile(ProgramPath, "Program");
		CFile::fs_SetAttributes(DataPath, c_Data);
		CFile::fs_SetAttributes(ProgramPath, c_Program);

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		auto fVerifyDirectory = [&]
			{
				return fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), TCVector<CByteVector>{Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
			}
		;

		{
			DMibTestPath("Unchanged");
			auto fVerifyFiles = fVerifyDirectory();
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectNoException(Result.f_Access());
		}
		{
			DMibTestPath("Program without its executable bit");
			CFile::fs_SetAttributes(ProgramPath, c_Data);
			auto fVerifyFiles = fVerifyDirectory();
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectNoException(Result.f_Access());
		}
		{
			DMibTestPath("Data made executable");
			CFile::fs_SetAttributes(DataPath, c_Program);
			auto fVerifyFiles = fVerifyDirectory();
			auto Result = co_await fVerifyFiles().f_Wrap();
			if (CFile::fs_GetSupportedAttributes() & EFileAttrib_Executable)
				DMibExpectException(Result.f_Get(), DMibErrorInstance("Executable now, but not in the signed manifest: Data"));
			else
				DMibExpectNoException(Result.f_Access());
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with Changed Link in Directory") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_ChangedLink";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "TestSignDir";
		CFile::fs_CreateDirectory(TestDirPath);
		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1");
		CFile::fs_WriteStringToFile(TestDirPath / "File2.txt", "Content of file 2");

		CStr LinkPath = TestDirPath / "Link.txt";
		CFile::fs_CreateSymbolicLink("File1.txt", LinkPath, EFileAttrib_File, ESymbolicLinkFlag_Relative);

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		auto fVerifyDirectory = [&](CStr const &_Path)
			{
				return fg_VerifyFiles(fg_TempCopy(_Path), fg_TempCopy(SignatureJson), TCVector<CByteVector>{Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
			}
		;

		{
			DMibTestPath("Unchanged");
			auto fVerifyFiles = fVerifyDirectory(TestDirPath);
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectNoException(Result.f_Access());
		}
		{
			DMibTestPath("Copied to another directory");
			CStr CopyPath = RootPath / "Copy";
			CFile::fs_DiffCopyFileOrDirectory(TestDirPath, CopyPath, nullptr);
			auto fVerifyFiles = fVerifyDirectory(CopyPath);
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectNoException(Result.f_Access());
		}
		{
			DMibTestPath("Changed target");
			CFile::fs_DeleteFile(LinkPath);
			CFile::fs_CreateSymbolicLink("File2.txt", LinkPath, EFileAttrib_File, ESymbolicLinkFlag_Relative);
			auto fVerifyFiles = fVerifyDirectory(TestDirPath);
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Link target differs from the signed manifest for Link.txt"));
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with Wrong CA") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_WrongCA";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate1;
		CSecureByteVector PrivateKey1;
		CCertificateOptions Options1;
		Options1.m_CommonName = "Code Signing Cert 1";
		Options1.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options1, Certificate1, PrivateKey1);

		CByteVector Certificate2;
		CSecureByteVector PrivateKey2;
		CCertificateOptions Options2;
		Options2.m_CommonName = "Code Signing Cert 2";
		Options2.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options2, Certificate2, PrivateKey2);

		CStr TestFilePath = RootPath / "test_wrong_ca.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test content");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey1), fg_TempCopy(Certificate1));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate2);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto Result = co_await fVerifyFiles().f_Wrap();
		NException::CExceptionPointer pDummy;
		DMibExpectException(Result.f_Get(), DMibErrorInstanceWrapped("Could not verify the signing certificate: Certificate chain check failed: self signed certificate", pDummy));

		co_return {};
	};

	DMibTestSuite("Sign with CA-signed Certificate") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_CASigned";
		fs_SetupTestPath(RootPath);

		CByteVector AuthorityCertificate;
		CSecureByteVector AuthorityPrivateKey;
		CCertificateOptions AuthorityOptions;
		AuthorityOptions.m_CommonName = "Test Root CA";
		AuthorityOptions.m_KeySetting = CPublicKeySettings_RSA{2048};
		AuthorityOptions.f_MakeCA();

		CCertificate::fs_GenerateSelfSignedCertAndKey(AuthorityOptions, AuthorityCertificate, AuthorityPrivateKey);

		CByteVector SigningCertRequest;
		CSecureByteVector SigningPrivateKey;
		CCertificateOptions SigningOptions;
		SigningOptions.m_CommonName = "Code Signing Certificate";
		SigningOptions.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		SigningOptions.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		SigningOptions.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateClientCertificateRequest(SigningOptions, SigningCertRequest, SigningPrivateKey);

		CByteVector SigningCertificate;
		CCertificate::fs_SignClientCertificate(AuthorityCertificate, AuthorityPrivateKey, SigningCertRequest, SigningCertificate);

		CStr TestFilePath = RootPath / "test_ca_signed.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Content signed with CA-issued certificate");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(SigningPrivateKey), fg_TempCopy(SigningCertificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(AuthorityCertificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto Result = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(Result);

		co_return {};
	};

	DMibTestSuite("Different Digest Algorithms") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_DigestAlgos";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Digest Algorithms";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "test_digest_algos.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test content for digest algorithms");

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		{
			DMibTestPath("SHA256");
			auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), CSecureByteVector(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA256);
			NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();
			DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA256");

			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectTrue(Result);
		}

		{
			DMibTestPath("SHA384");
			auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), CSecureByteVector(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA384);
			NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();
			DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA384");

			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectTrue(Result);
		}

		{
			DMibTestPath("SHA512");
			auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), CSecureByteVector(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA512);
			NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();
			DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA512");

			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyFiles().f_Wrap();
			DMibExpectTrue(Result);
		}

		co_return {};
	};

	DMibTestSuite("Verify Fails with Extra Files") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_ExtraFiles";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "TestSignDir";
		CFile::fs_CreateDirectory(TestDirPath);

		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1");
		CFile::fs_WriteStringToFile(TestDirPath / "File2.txt", "Content of file 2");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		CFile::fs_WriteStringToFile(TestDirPath / "extra_file.txt", "This file was not signed");

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto Result = co_await fVerifyFiles().f_Wrap();
		DMibExpectException(Result.f_Get(), DMibErrorInstance("Entry absent from the signed manifest: extra_file.txt"));

		co_return {};
	};

	DMibTestSuite("Sign with Timestamp using DigiCert TSA") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_TimestampDigiCert";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing with Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestTimestampFile.txt";
		CStr TestContent = "This file will be signed with a RFC 3161 timestamp from DigiCert TSA.\n";
		CFile::fs_WriteStringToFile(TestFilePath, TestContent);

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA256, fg_TempCopy(TimestampOpts));

		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);
		DMibExpectTrue(SignatureJson["TimestampToken"].f_IsBinary());
		DMibExpectTrue(SignatureJson["TimestampToken"].f_Binary().f_GetLen() > 0);

		DMibConOut("Timestamp token size: {} bytes\n", SignatureJson["TimestampToken"].f_Binary().f_GetLen());

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(VerifyResult);

		co_return {};
	};

	DMibTestSuite("Sign with Two Timestamp Servers Configured") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_TimestampMultiple";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Code Signing with Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestTimestampFile.txt";
		CStr TestContent = "This file will be signed with a RFC 3161 timestamp.\n";
		CFile::fs_WriteStringToFile(TestFilePath, TestContent);

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.sectigo.com");
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA384, fg_TempCopy(TimestampOpts));

		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);
		DMibExpectTrue(SignatureJson["TimestampToken"].f_IsBinary());
		DMibExpectTrue(SignatureJson["TimestampToken"].f_Binary().f_GetLen() > 0);

		DMibConOut("Timestamp token size: {} bytes\n", SignatureJson["TimestampToken"].f_Binary().f_GetLen());
		DMibConOut("Digest algorithm: {}\n", SignatureJson["DigestAlgorithm"].f_String());

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(VerifyResult);

		co_return {};
	};

	DMibTestSuite("Sign with Multiple Timestamp URLs (Fallback)") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_TimestampFallback";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Timestamp Fallback";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestFallback.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Testing timestamp fallback");

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://invalid-timestamp-server.example.com");
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA256, fg_TempCopy(TimestampOpts));

		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);
		DMibExpectTrue(SignatureJson["TimestampToken"].f_IsBinary());
		DMibExpectTrue(SignatureJson["TimestampToken"].f_Binary().f_GetLen() > 0);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(VerifyResult);

		co_return {};
	};

	DMibTestSuite("Sign Directory with Timestamp") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_DirectoryTimestamp";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Directory with Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "TestSignDir";
		CFile::fs_CreateDirectory(TestDirPath);

		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Content of file 1");
		CFile::fs_WriteStringToFile(TestDirPath / "File2.txt", "Content of file 2");
		CFile::fs_CreateDirectory(TestDirPath / "SubDir");
		CFile::fs_WriteStringToFile(TestDirPath / "SubDir" / "File3.txt", "Content of file 3");

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA512, fg_TempCopy(TimestampOpts));

		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpect(SignatureJson["InputType"].f_String(), ==, "Directory");
		DMibExpect(SignatureJson["DigestAlgorithm"].f_String(), ==, "SHA512");
		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);
		DMibExpectTrue(SignatureJson["TimestampToken"].f_Binary().f_GetLen() > 0);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(VerifyResult);

		co_return {};
	};

	DMibTestSuite("Timestamp Verification Rejects Invalid CA") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_TimestampInvalidCA";
		fs_SetupTestPath(RootPath);

		CByteVector SigningCertificate;
		CSecureByteVector SigningPrivateKey;
		CCertificateOptions SigningOptions;
		SigningOptions.m_CommonName = "Test Code Signing";
		SigningOptions.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		SigningOptions.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		SigningOptions.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_CodeSigning);

		CCertificate::fs_GenerateSelfSignedCertAndKey(SigningOptions, SigningCertificate, SigningPrivateKey);

		CByteVector UnrelatedCA;
		CSecureByteVector UnrelatedPrivateKey;
		CCertificateOptions UnrelatedOptions;
		UnrelatedOptions.m_CommonName = "Unrelated CA";
		UnrelatedOptions.m_KeySetting = CPublicKeySettings_EC_Secp384r1{};
		UnrelatedOptions.f_AddExtension_BasicConstraints(true, 1);

		CCertificate::fs_GenerateSelfSignedCertAndKey(UnrelatedOptions, UnrelatedCA, UnrelatedPrivateKey);

		CStr TestFilePath = RootPath / "TestInvalidCA.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "This file is signed with a timestamp");

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(SigningPrivateKey), fg_TempCopy(SigningCertificate), EDigestType_SHA256, fg_TempCopy(TimestampOpts));

		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(SigningCertificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_RequireTimestamp;
		VerifyOpts.m_TimestampTrustedCACertificates.f_InsertLast(UnrelatedCA);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();

		DMibExpectFalse(VerifyResult);
		NException::CExceptionPointer pDummy;
		DMibExpectException
			(
				VerifyResult.f_Get()
				, DMibErrorInstanceWrapped("Could not verify the signature timestamp: Timestamp certificate chain check failed: unable to get local issuer certificate", pDummy)
			)
		;

		co_return {};
	};

	DMibTestSuite("Detached Signature with Timestamp") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_Detached";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Detached Signature";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);
		auto PublicKey = CCertificate::fs_GetCertificatePublicKey(Certificate).f_ToSecure();

		CStr TestFilePath = RootPath / "Test.json";
		CFile::fs_WriteStringToFile(TestFilePath, "{}\n");

		auto PostQuantum = fs_CreatePostQuantumChain();

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs = {"http://timestamp.digicert.com", "http://timestamp.sectigo.com"};

		auto fSignFiles = fg_SignFiles
			(
				fg_TempCopy(TestFilePath)
				, fg_Move(PrivateKey)
				, fg_TempCopy(Certificate)
				, EDigestType_SHA512
				, fg_Move(TimestampOpts)
				, ESignatureFormat::mc_Detached
				, fg_TempCopy(PostQuantum.m_Signer)
			)
		;
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpect(SignatureJson["Certificate"].f_Binary(), ==, Certificate);

		auto Signature = SignatureJson["Signature"].f_Binary();
		DMibExpectTrue(CPublicCrypto::fs_VerifySignature(CFile::fs_ReadFile(TestFilePath).f_ToSecure(), PublicKey, Signature.f_ToSecure(), EDigestType_SHA512));

		auto TimestampToken = SignatureJson["TimestampToken"].f_Binary();
		auto TimestampInfo = fg_ParseTimestampToken(TimestampToken);
		DMibExpect(TimestampInfo.m_MessageImprintAlgorithm, ==, EDigestType_SHA512);

		auto SignatureDigest = CHash_SHA512::fs_DigestFromData(Signature);
		CByteVector SignatureDigestData((uint8 const *)&SignatureDigest, sizeof(SignatureDigest));
		DMibExpectNoException(fg_VerifyTimestamp(TimestampToken, SignatureDigestData, EDigestType_SHA512, CTimestampVerificationOptions{}));

		auto fDigest = [](CByteVector const &_Data)
			{
				return CHash_SHA512::fs_DigestFromData(_Data).f_GetString();
			}
		;
		CStr Message
			= "Malterlib post-quantum code signature 1\nFormat: Detached\nContent: {}\nCertificate: {}\nSignature: {}\nTimestampToken: {}\n"_f
			<< fDigest(CFile::fs_ReadFile(TestFilePath))
			<< fDigest(Certificate)
			<< fDigest(Signature)
			<< fDigest(TimestampToken)
		;
		auto &PostQuantumJson = SignatureJson["PostQuantum"];
		DMibExpect(PostQuantumJson["Certificate"].f_Binary(), ==, PostQuantum.m_Signer.m_Certificate);
		DMibExpectTrue
			(
				CPublicCrypto::fs_VerifySignature
				(
					CSecureByteVector((uint8 const *)Message.f_GetStr(), Message.f_GetLen())
					, CCertificate::fs_GetCertificatePublicKey(PostQuantum.m_Signer.m_Certificate).f_ToSecure()
					, PostQuantumJson["Signature"].f_Binary().f_ToSecure()
				)
			)
		;

		auto Content = CFile::fs_ReadFile(TestFilePath);
		CDetachedSignature const Detached
			{
				.m_Signature = Signature
				, .m_Certificate = Certificate
				, .m_TimestampToken = TimestampToken
				, .m_PostQuantumSignature = PostQuantumJson["Signature"].f_Binary()
				, .m_PostQuantumCertificate = PostQuantumJson["Certificate"].f_Binary()
			}
		;
		CVerifyOptions const VerifyOptions{.m_PostQuantumTrustedCACertificates = {PostQuantum.m_Root}, .m_AllowedKeyTypes = {CPublicKeySettings_EC_Secp521r1{}}};
		auto fVerify = [&](CByteVector const &_Content, CDetachedSignature const &_Signature, CVerifyOptions const &_Options) -> CStr
			{
				try
				{
					NException::CDisableExceptionTraceScope DisableTrace;
					fg_VerifyDetachedSignature(_Content, _Signature, {Certificate}, _Options);
				}
				catch (NException::CException const &_Exception)
				{
					return _Exception.f_GetErrorStr();
				}

				return {};
			}
		;
		DMibExpect(fVerify(Content, Detached, VerifyOptions), ==, "");

		{
			DMibTestPath("Changed Content");
			auto Changed = Content;
			Changed[0] ^= 1;
			DMibExpect(fVerify(Changed, Detached, VerifyOptions), ==, "Detached signature verification failed");
		}
		umint iMember = 0;
		for
		(
			auto pMember :
			{
				&CDetachedSignature::m_Signature
				, &CDetachedSignature::m_Certificate
				, &CDetachedSignature::m_TimestampToken
				, &CDetachedSignature::m_PostQuantumSignature
				, &CDetachedSignature::m_PostQuantumCertificate
			}
		)
		{
			DMibTestPath("Member {}"_f << iMember++);
			auto Changed = Detached;
			(Changed.*pMember)[(Changed.*pMember).f_GetLen() / 2] ^= 1;
			DMibExpect(fVerify(Content, Changed, VerifyOptions), !=, "");

			auto Missing = Detached;
			(Missing.*pMember).f_Clear();
			DMibExpect(fVerify(Content, Missing, VerifyOptions), !=, "");
		}
		{
			DMibTestPath("Post-Quantum Policy");
			auto Classical = Detached;
			Classical.m_PostQuantumSignature.f_Clear();
			Classical.m_PostQuantumCertificate.f_Clear();
			DMibExpect(fVerify(Content, Classical, VerifyOptions), ==, "The required post-quantum signature is missing");

			auto Optional = VerifyOptions;
			Optional.m_Flags = EVerifyFlag::mc_RequireTimestamp;
			DMibExpect(fVerify(Content, Classical, Optional), ==, "");

			auto Invalid = Detached;
			Invalid.m_PostQuantumSignature[0] ^= 1;
			DMibExpect(fVerify(Content, Invalid, Optional), ==, "Post-quantum signature verification failed");

			auto NoRoots = VerifyOptions;
			NoRoots.m_PostQuantumTrustedCACertificates.f_Clear();
			DMibExpect(fVerify(Content, Detached, NoRoots), ==, "Post-quantum verification requires a trusted SLH-DSA-SHAKE-256f root");

			auto OtherRoot = VerifyOptions;
			OtherRoot.m_PostQuantumTrustedCACertificates = {fs_CreatePostQuantumChain().m_Root};
			DMibExpect(fVerify(Content, Detached, OtherRoot), !=, "");
		}
		{
			DMibTestPath("Other Key Type");
			auto OtherKeyType = VerifyOptions;
			OtherKeyType.m_AllowedKeyTypes = {CPublicKeySettings_EC_Secp384r1{}};
			DMibExpect(fVerify(Content, Detached, OtherKeyType).f_Find("Cannot confirm the signing key is allowed"), >=, 0);
		}
		{
			DMibTestPath("Manifest Signature");
			CStr ManifestMessage = Message.f_Replace("Detached", "Manifest");
			DMibAssert(ManifestMessage, !=, Message);

			auto Manifest = Detached;
			Manifest.m_PostQuantumSignature = CPublicCrypto::fs_SignMessage
				(
					CSecureByteVector((uint8 const *)ManifestMessage.f_GetStr(), ManifestMessage.f_GetLen())
					, CPublicCrypto::fs_ConvertToDer_PrivateKey(PostQuantum.m_Signer.m_PrivateKey)
				)
				.f_ToInsecure()
			;
			DMibExpect(fVerify(Content, Manifest, VerifyOptions), ==, "Post-quantum signature verification failed");
		}

		co_return {};
	};

	DMibTestSuite("Signing Rejects Untrusted Timestamp") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_UntrustedTimestamp";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Untrusted Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "Test.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs = {"http://timestamp.digicert.com"};
		TimestampOpts.m_TimestampTrustedCACertificates = {Certificate};

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA512, fg_Move(TimestampOpts));
		auto Result = co_await fSignFiles().f_Wrap();

		DMibAssertTrue(!Result);
		DMibExpect(Result.f_GetExceptionStr().f_Find("Cannot verify the timestamp from http://timestamp.digicert.com"), >=, 0);

		co_return {};
	};

	DMibTestSuite("Invalid Manifest Digest") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_InvalidManifestDigest";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Invalid Digest";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "Test.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		for (auto &File : SignatureJson["Manifest"].f_Object())
			File.f_Value()["Digest"] = CByteVector{1, 2, 3};

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
		auto Result = co_await fVerifyFiles().f_Wrap();

		DMibAssertTrue(!Result);
		DMibExpect(Result.f_GetExceptionStr().f_Find("Digest is wrong size"), >=, 0);

		co_return {};
	};

#ifndef DPlatformFamily_Windows
	DMibTestSuite("Unreadable File Fails Signing and Verification") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_Unreadable";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Unreadable File";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestDirPath = RootPath / "Directory";
		CFile::fs_CreateDirectory(TestDirPath);
		CFile::fs_WriteStringToFile(TestDirPath / "File1.txt", "Test");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestDirPath), fg_TempCopy(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		CStr UnreadablePath = TestDirPath / "File2.txt";
		CFile::fs_WriteStringToFile(UnreadablePath, "Test");
		CFile::fs_SetAttributes(UnreadablePath, EFileAttrib_UnixAttributesValid);

		bool bCanReadAnyway = false; // The process may retain read access despite the file mode.
		try
		{
			CFile::fs_ReadFile(UnreadablePath);
			bCanReadAnyway = true;
		}
		catch (NFile::CExceptionFile const &)
		{
		}

		if (!bCanReadAnyway)
		{
			auto fSignAgain = fg_SignFiles(fg_TempCopy(TestDirPath), fg_TempCopy(PrivateKey), fg_TempCopy(Certificate));
			auto SignResult = co_await fSignAgain().f_Wrap();
			DMibExpectTrue(!SignResult);

			auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestDirPath), fg_Move(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
			auto VerifyResult = co_await fVerifyFiles().f_Wrap();
			DMibExpectTrue(!VerifyResult);

			CFile::fs_DeleteFile(UnreadablePath);

			CStr UnlistablePath = TestDirPath / "Directory";
			CFile::fs_CreateDirectory(UnlistablePath);
			CFile::fs_WriteStringToFile(UnlistablePath / "File3.txt", "Test");
			CFile::fs_SetAttributes(UnlistablePath, EFileAttrib_UnixAttributesValid);
			auto RestoreAttributes = g_OnScopeExit / [&]
				{
					CFile::fs_SetAttributes(UnlistablePath, EFileAttrib_UnixAttributesValid | EFileAttrib_UserRead | EFileAttrib_UserWrite | EFileAttrib_UserExecute);
				}
			;

			auto fSignUnlistable = fg_SignFiles(fg_TempCopy(TestDirPath), fg_TempCopy(PrivateKey), fg_TempCopy(Certificate));
			auto UnlistableResult = co_await fSignUnlistable().f_Wrap();
			DMibExpectTrue(!UnlistableResult);
		}

		co_return {};
	};

	DMibTestSuite("File Name That Matches Other Files") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_Wildcard";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Wildcard";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "File?.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");
		CFile::fs_WriteStringToFile(RootPath / "File1.txt", "Other");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		CFile::fs_DeleteFile(RootPath / "File1.txt");

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectNoException(VerifyResult.f_Access());

		co_return {};
	};
#endif

	DMibTestSuite("Timestamp Verification of Expired Certificate") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_Expired";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Expired Certificate";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		{
			using namespace NMib::NCryptography::NBoringSSL;

			X509 *pCertificate = fg_LoadCertificate(Certificate);
			auto CleanupCertificate = g_OnScopeExit / [&]
				{
					X509_free(pCertificate);
				}
			;
			EVP_PKEY *pKey = fg_LoadPrivateKey(PrivateKey);
			auto CleanupKey = g_OnScopeExit / [&]
				{
					EVP_PKEY_free(pKey);
				}
			;

			X509_gmtime_adj(X509_getm_notAfter(pCertificate), 10);
			DMibAssertTrue(X509_sign(pCertificate, pKey, EVP_sha256()) > 0);
			Certificate = fg_ConvertX509ToBinary(pCertificate);
		}

		CStr TestFilePath = RootPath / "Test.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");

		CTimestampOptions TimestampOptions;
		TimestampOptions.m_TimestampURLs = {"http://timestamp.digicert.com", "http://timestamp.sectigo.com"};

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA512, fg_Move(TimestampOptions));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		while (CCertificate::fs_GetCertificateExpirationTime(Certificate) >= NTime::CTime::fs_NowUTC() - NTime::CTimeSpanConvert::fs_CreateSecondSpan(1))
			co_await NConcurrency::fg_Timeout(0.5);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectNoException(VerifyResult.f_Access());

		SignatureJson.f_RemoveMember("TimestampToken");
		auto fVerifyWithoutTimestamp = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
		auto WithoutTimestampResult = co_await fVerifyWithoutTimestamp().f_Wrap();
		DMibAssertTrue(!WithoutTimestampResult);
		DMibExpect(WithoutTimestampResult.f_GetExceptionStr().f_Find("expired"), >=, 0);

		co_return {};
	};

	DMibTestSuite("Verify Fails with Certificate for Other Usage") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_OtherUsage";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Other Usage";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};
		Options.f_AddExtension_KeyUsage(EKeyUsage_DigitalSignature);
		Options.f_AddExtension_ExtendedKeyUsage(EExtendedKeyUsage_ServerAuth);

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "Test.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(SignatureJson), {Certificate}, CVerifyOptions{.m_Flags = EVerifyFlag::mc_None});
		auto Result = co_await fVerifyFiles().f_Wrap();
		DMibAssertTrue(!Result);
		DMibExpect(Result.f_GetExceptionStr().f_Find("Could not confirm that the certificate permits code signing"), >=, 0);

		co_return {};
	};

	DMibTestSuite("Signing Rejects Key of Other Certificate") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_OtherKey";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CByteVector OtherCertificate;
		CSecureByteVector PrivateKey;
		CSecureByteVector OtherPrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Other Key";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);
		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, OtherCertificate, OtherPrivateKey);

		CStr TestFilePath = RootPath / "Test.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(OtherPrivateKey), fg_Move(Certificate));
		auto Result = co_await fSignFiles().f_Wrap();
		DMibAssertTrue(!Result);
		DMibExpect(Result.f_GetExceptionStr().f_Find("Could not confirm that the private key matches the signing certificate"), >=, 0);

		co_return {};
	};

	DMibTestSuite("Signing Rejects Link") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_LinkRoot";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Link";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CFile::fs_WriteStringToFile(RootPath / "Test.txt", "Test");
		CStr LinkPath = RootPath / "Link.txt";
		CFile::fs_CreateSymbolicLink("Test.txt", LinkPath, EFileAttrib_File, ESymbolicLinkFlag_Relative);

		auto fSignFiles = fg_SignFiles(fg_TempCopy(LinkPath), fg_Move(PrivateKey), fg_Move(Certificate));
		auto Result = co_await fSignFiles().f_Wrap();
		DMibAssertTrue(!Result);
		DMibExpect(Result.f_GetExceptionStr().f_Find("is a link"), >=, 0);

		co_return {};
	};

	DMibTestSuite("Detached Signature Rejects Unsupported Input") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_DetachedRejects";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Detached Signature";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "Test.json";
		CFile::fs_WriteStringToFile(TestFilePath, "{}\n");
		CStr LinkPath = RootPath / "Link.json";
		CFile::fs_CreateSymbolicLink("Test.json", LinkPath, EFileAttrib_File, ESymbolicLinkFlag_Relative);

		auto fSign = [&](CStr const &_Path, EDigestType _Digest, TCVector<CStr> const &_TimestampURLs)
			{
				return fg_SignFiles
					(
						fg_TempCopy(_Path)
						, fg_TempCopy(PrivateKey)
						, fg_TempCopy(Certificate)
						, _Digest
						, CTimestampOptions{.m_TimestampURLs = _TimestampURLs}
						, ESignatureFormat::mc_Detached
					)
				;
			}
		;

		// These checks must reject the input before sending a timestamp request.
		TCVector<CStr> TimestampURLs{"http://localhost:1"};
		auto NotRegularFile = DMibErrorInstance("Detached signing requires a single regular file");
		{
			DMibTestPath("Directory");
			auto fSignFiles = fSign(RootPath, EDigestType_SHA512, TimestampURLs);
			auto Result = co_await fSignFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), NotRegularFile);
		}
		{
			DMibTestPath("Link");
			auto fSignFiles = fSign(LinkPath, EDigestType_SHA512, TimestampURLs);
			auto Result = co_await fSignFiles().f_Wrap();
			DMibAssertTrue(!Result);
			DMibExpect(Result.f_GetExceptionStr().f_Find("is a link"), >=, 0);
		}
		{
			DMibTestPath("Other digest");
			auto fSignFiles = fSign(TestFilePath, EDigestType_SHA256, TimestampURLs);
			auto Result = co_await fSignFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Detached signing requires SHA-512"));
		}
		{
			DMibTestPath("No timestamp servers");
			auto fSignFiles = fSign(TestFilePath, EDigestType_SHA512, {});
			auto Result = co_await fSignFiles().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Configure a timestamp server for detached signing"));
		}

		co_return {};
	};

	DMibTestSuite("Verify Signature Without Timestamp With mc_None Flag") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_NoTimestamp";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test No Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestNoTimestamp.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "No timestamp on this signature");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") == nullptr);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_Flags = EVerifyFlag::mc_None;

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectTrue(VerifyResult);

		co_return {};
	};

	DMibTestSuite("Verify Fails Without Timestamp When Required") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_RequireTimestamp";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Require Timestamp";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestRequireTimestamp.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "This signature requires a timestamp");

		auto fSignFiles = fg_SignFiles(fg_TempCopy(TestFilePath), fg_Move(PrivateKey), fg_TempCopy(Certificate));
		NEncoding::CEJsonSorted SignatureJson = co_await fSignFiles();

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") == nullptr);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = EVerifyFlag::mc_RequireTimestamp});
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();

		DMibExpectFalse(VerifyResult);
		DMibExpectException(VerifyResult.f_Get(), DMibErrorInstance("The signature lacks the required timestamp"));

		auto fVerifyWithToken = [&](NEncoding::CEJsonSorted const &_Token, EVerifyFlag _Flags)
			{
				NEncoding::CEJsonSorted TokenSignatureJson = SignatureJson;
				TokenSignatureJson["TimestampToken"] = _Token;

				return fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(TokenSignatureJson), fg_TempCopy(TrustedCAs), CVerifyOptions{.m_Flags = _Flags});
			}
		;

		auto InvalidToken = DMibErrorInstance("TimestampToken must contain nonempty binary data");
		{
			DMibTestPath("Empty token, required");
			auto fVerifyToken = fVerifyWithToken(CByteVector(), EVerifyFlag::mc_RequireTimestamp);
			auto Result = co_await fVerifyToken().f_Wrap();
			DMibExpectException(Result.f_Get(), InvalidToken);
		}
		{
			DMibTestPath("Empty token, not required");
			auto fVerifyToken = fVerifyWithToken(CByteVector(), EVerifyFlag::mc_None);
			auto Result = co_await fVerifyToken().f_Wrap();
			DMibExpectException(Result.f_Get(), InvalidToken);
		}
		{
			DMibTestPath("Token of the wrong type, not required");
			auto fVerifyToken = fVerifyWithToken("Token", EVerifyFlag::mc_None);
			auto Result = co_await fVerifyToken().f_Wrap();
			DMibExpectException(Result.f_Get(), InvalidToken);
		}

		co_return {};
	};

	DMibTestSuite("Post-Quantum Signature") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_PostQuantum";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Classical Signing";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		auto PostQuantum = fs_CreatePostQuantumChain();
		auto OtherPostQuantum = fs_CreatePostQuantumChain();
		DMibExpect(PostQuantum.m_Root.f_GetLen(), <, umint(1000));

		CStr TestFilePath = RootPath / "Test.txt";
		CStr OtherFilePath = RootPath / "Other.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "Test");
		CFile::fs_WriteStringToFile(OtherFilePath, "Othr");

		auto fSign = [&](CStr const &_Path, CPostQuantumSigner const &_Signer)
			{
				return fg_SignFiles(fg_TempCopy(_Path), fg_TempCopy(PrivateKey), fg_TempCopy(Certificate), EDigestType_SHA512, {}, ESignatureFormat::mc_Manifest, fg_TempCopy(_Signer));
			}
		;

		auto fSignFiles = fSign(TestFilePath, PostQuantum.m_Signer);
		NEncoding::CEJsonSorted const SignatureJson = co_await fSignFiles();
		auto fSignOther = fSign(OtherFilePath, PostQuantum.m_Signer);
		NEncoding::CEJsonSorted const OtherSignatureJson = co_await fSignOther();
		auto fSignAgain = fSign(TestFilePath, PostQuantum.m_Signer);
		NEncoding::CEJsonSorted const AgainSignatureJson = co_await fSignAgain();

		CVerifyOptions const VerifyOptions
			{
				.m_Flags = EVerifyFlag::mc_RequirePostQuantum
				, .m_PostQuantumTrustedCACertificates = {PostQuantum.m_Root}
				, .m_AllowedKeyTypes = {CPublicKeySettings_EC_Secp521r1{}}
			}
		;

		auto fVerify = [&](NEncoding::CEJsonSorted _SignatureJson, CVerifyOptions _Options) -> NConcurrency::TCUnsafeFuture<CStr>
			{
				auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_Move(_SignatureJson), {Certificate}, fg_Move(_Options));
				auto Result = co_await fVerifyFiles().f_Wrap();

				co_return Result ? CStr() : Result.f_GetExceptionStr();
			}
		;

		DMibExpect(co_await fVerify(SignatureJson, VerifyOptions), ==, "");
		DMibExpect(co_await fVerify(AgainSignatureJson, VerifyOptions), ==, "");

		CStr const SignatureFailed = "Post-quantum signature verification failed";
		{
			DMibTestPath("Missing");
			auto Json = SignatureJson;
			Json.f_RemoveMember("PostQuantum");
			DMibExpect(co_await fVerify(Json, VerifyOptions), ==, "The required PostQuantum field is missing");

			auto Optional = VerifyOptions;
			Optional.m_Flags = EVerifyFlag::mc_None;
			DMibExpect(co_await fVerify(Json, Optional), ==, "");
		}
		{
			DMibTestPath("No roots");
			auto NoRoots = VerifyOptions;
			NoRoots.m_PostQuantumTrustedCACertificates.f_Clear();
			DMibExpect(co_await fVerify(SignatureJson, NoRoots), ==, "Post-quantum verification requires a trusted SLH-DSA-SHAKE-256f root");

			NoRoots.m_Flags = EVerifyFlag::mc_None;
			DMibExpect(co_await fVerify(SignatureJson, NoRoots), ==, "");
		}
		{
			DMibTestPath("Of another file");
			auto Json = SignatureJson;
			Json["PostQuantum"] = *OtherSignatureJson.f_GetMember("PostQuantum");
			DMibExpect(co_await fVerify(Json, VerifyOptions), ==, SignatureFailed);

			auto Optional = VerifyOptions;
			Optional.m_Flags = EVerifyFlag::mc_None;
			DMibExpect(co_await fVerify(Json, Optional), ==, SignatureFailed);
		}
		{
			DMibTestPath("Other classical signature of the same file");
			auto Json = SignatureJson;
			Json["Signature"] = *AgainSignatureJson.f_GetMember("Signature");
			DMibExpect(co_await fVerify(Json, VerifyOptions), ==, SignatureFailed);
		}
		{
			DMibTestPath("Changed classical certificate");
			auto Json = SignatureJson;
			auto Changed = Certificate;
			Changed.f_Insert(uint8('\n'));
			Json["Certificate"] = Changed;
			DMibExpect(co_await fVerify(Json, VerifyOptions), ==, SignatureFailed);
		}
		{
			DMibTestPath("Other root");
			auto OtherRoot = VerifyOptions;
			OtherRoot.m_PostQuantumTrustedCACertificates = {OtherPostQuantum.m_Root};
			DMibExpect((co_await fVerify(SignatureJson, OtherRoot)).f_Find("Certificate chain check failed"), >=, 0);
		}
		{
			DMibTestPath("Certificate by digest");
			auto Json = SignatureJson;
			auto Extracted = fg_ExtractPostQuantumCertificate(Json);
			DMibExpect(Extracted, ==, PostQuantum.m_Signer.m_Certificate);
			DMibExpect(Json.f_ToString().f_GetLen(), <, umint(12000));
			DMibExpect((co_await fVerify(Json, VerifyOptions)).f_Find("No supplied certificate matches PostQuantum.CertificateDigest"), >=, 0);

			auto WithCertificate = VerifyOptions;
			WithCertificate.m_PostQuantumCertificates = {OtherPostQuantum.m_Signer.m_Certificate, Extracted};
			DMibExpect(co_await fVerify(Json, WithCertificate), ==, "");

			Extracted.f_Insert(uint8('\n'));
			WithCertificate.m_PostQuantumCertificates = {Extracted};
			DMibExpect((co_await fVerify(Json, WithCertificate)).f_Find("No supplied certificate matches PostQuantum.CertificateDigest"), >=, 0);

			DMibExpectException(fg_ExtractPostQuantumCertificate(Json), DMibErrorInstance("Expected an embedded binary certificate in PostQuantum.Certificate"));
		}
		{
			DMibTestPath("Classical key type");
			auto OtherKeyType = VerifyOptions;
			OtherKeyType.m_AllowedKeyTypes = {CPublicKeySettings_EC_Secp384r1{}};
			DMibExpect((co_await fVerify(SignatureJson, OtherKeyType)).f_Find("Cannot confirm the signing key is allowed"), >=, 0);
		}
		{
			DMibTestPath("Without key usage extensions");
			auto RequireKeyUsage = VerifyOptions;
			RequireKeyUsage.m_Flags |= EVerifyFlag::mc_RequireKeyUsage;
			DMibExpect((co_await fVerify(SignatureJson, RequireKeyUsage)).f_Find("must include both keyUsage and extendedKeyUsage"), >=, 0);

			auto Json = SignatureJson;
			CCertificateOptions NoUsageOptions;
			NoUsageOptions.m_CommonName = "Test No Usage";
			NoUsageOptions.m_KeySetting = CPublicKeySettings_MlDsa_87{};
			CByteVector Request;
			CSecureByteVector Key;
			CByteVector NoUsageCertificate;
			CCertificate::fs_GenerateClientCertificateRequest(NoUsageOptions, Request, Key);
			CCertificate::fs_SignClientCertificate(PostQuantum.m_Root, PostQuantum.m_RootKey, Request, NoUsageCertificate);
			Json["PostQuantum"]["Certificate"] = NoUsageCertificate;
			DMibExpect((co_await fVerify(Json, VerifyOptions)).f_Find("must include both keyUsage and extendedKeyUsage"), >=, 0);
		}
		{
			DMibTestPath("Classical root");
			CByteVector ClassicalRoot;
			CSecureByteVector ClassicalRootKey;
			CCertificateOptions RootOptions;
			RootOptions.m_CommonName = "Test Classical Root";
			RootOptions.m_KeySetting = CPublicKeySettings_EC_Secp521r1{};
			RootOptions.f_MakeCA();
			CCertificate::fs_GenerateSelfSignedCertAndKey(RootOptions, ClassicalRoot, ClassicalRootKey);

			auto fSignClassicalRoot = fSign(TestFilePath, fs_IssueSigner(ClassicalRoot, ClassicalRootKey, CPublicKeySettings_MlDsa_87{}));
			auto Json = co_await fSignClassicalRoot();

			auto WithClassicalRoot = VerifyOptions;
			WithClassicalRoot.m_PostQuantumTrustedCACertificates = {ClassicalRoot};
			DMibExpect((co_await fVerify(Json, WithClassicalRoot)).f_Find("Cannot confirm the issuer key is allowed"), >=, 0);
		}
		{
			DMibTestPath("Trusted signing certificate");
			auto Pinned = VerifyOptions;
			Pinned.m_PostQuantumTrustedCACertificates = {PostQuantum.m_Signer.m_Certificate};
			DMibExpect((co_await fVerify(SignatureJson, Pinned)).f_Find("A trusted root must issue the post-quantum signing certificate directly"), >=, 0);
		}
		{
			DMibTestPath("Classical signing certificate of the root");
			auto Json = SignatureJson;
			Json["PostQuantum"]["Certificate"] = fs_IssueSigner(PostQuantum.m_Root, PostQuantum.m_RootKey, CPublicKeySettings_EC_Secp521r1{}).m_Certificate;
			DMibExpect((co_await fVerify(Json, VerifyOptions)).f_Find("Cannot confirm the signing key is allowed"), >=, 0);
		}
		{
			DMibTestPath("Expired");
			auto Json = SignatureJson;
			Json["PostQuantum"]["Certificate"] = fs_IssueSigner(PostQuantum.m_Root, PostQuantum.m_RootKey, CPublicKeySettings_MlDsa_87{}, -1).m_Certificate;
			DMibExpect((co_await fVerify(Json, VerifyOptions)).f_Find("expired"), >=, 0);
		}
		{
			DMibTestPath("Other usage");
			auto Json = SignatureJson;
			Json["PostQuantum"]["Certificate"] = fs_IssueSigner(PostQuantum.m_Root, PostQuantum.m_RootKey, CPublicKeySettings_MlDsa_87{}, 365, false).m_Certificate;
			DMibExpect((co_await fVerify(Json, VerifyOptions)).f_Find("Could not confirm that the certificate permits code signing"), >=, 0);
		}
		{
			DMibTestPath("Signing with the wrong key");
			auto fSignMismatch = fSign(TestFilePath, {PostQuantum.m_Signer.m_PrivateKey, OtherPostQuantum.m_Signer.m_Certificate});
			auto Mismatch = co_await fSignMismatch().f_Wrap();
			DMibAssertTrue(!Mismatch);
			DMibExpect(Mismatch.f_GetExceptionStr().f_Find("Could not confirm that the private key matches the post-quantum signing certificate"), >=, 0);

			auto fSignClassical = fSign(TestFilePath, {PrivateKey, Certificate});
			auto Classical = co_await fSignClassical().f_Wrap();
			DMibAssertTrue(!Classical);
			DMibExpect(Classical.f_GetExceptionStr().f_Find("must be an ML-DSA-87 key"), >=, 0);
		}

		co_return {};
	};

	DMibTestSuite("Verify Passes With Timestamp and Post-Quantum Signature") -> NConcurrency::TCFuture<void>
	{
		CStr RootPath = CFile::fs_GetProgramDirectory() / "SignFiles_RequireTimestampPass";
		fs_SetupTestPath(RootPath);

		CByteVector Certificate;
		CSecureByteVector PrivateKey;
		CCertificateOptions Options;
		Options.m_CommonName = "Test Require Timestamp Pass";
		Options.m_KeySetting = CPublicKeySettings_EC_Secp256r1{};

		CCertificate::fs_GenerateSelfSignedCertAndKey(Options, Certificate, PrivateKey);

		CStr TestFilePath = RootPath / "TestRequireTimestampPass.txt";
		CFile::fs_WriteStringToFile(TestFilePath, "This signature has a timestamp");

		auto PostQuantum = fs_CreatePostQuantumChain();

		CTimestampOptions TimestampOpts;
		TimestampOpts.m_TimestampURLs.f_InsertLast("http://timestamp.digicert.com");

		auto fSignFiles = fg_SignFiles
			(
				fg_TempCopy(TestFilePath)
				, fg_TempCopy(PrivateKey)
				, fg_TempCopy(Certificate)
				, EDigestType_SHA256
				, fg_TempCopy(TimestampOpts)
				, ESignatureFormat::mc_Manifest
				, fg_TempCopy(PostQuantum.m_Signer)
			)
		;
		auto SignResult = co_await fSignFiles().f_Wrap();
		DMibExpectTrue(SignResult);

		NEncoding::CEJsonSorted SignatureJson = *SignResult;

		DMibExpectTrue(SignatureJson.f_GetMember("TimestampToken") != nullptr);

		TCVector<CByteVector> TrustedCAs;
		TrustedCAs.f_InsertLast(Certificate);

		CVerifyOptions VerifyOpts;
		VerifyOpts.m_PostQuantumTrustedCACertificates = {PostQuantum.m_Root};

		auto fVerifyFiles = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
		auto VerifyResult = co_await fVerifyFiles().f_Wrap();
		DMibExpectNoException(VerifyResult.f_Access());

		{
			DMibTestPath("Post-quantum certificate expired when signing");
			auto Expired = fs_IssueSigner(PostQuantum.m_Root, PostQuantum.m_RootKey, CPublicKeySettings_MlDsa_87{}, -1);
			auto fSignExpired = fg_SignFiles
				(
					fg_TempCopy(TestFilePath)
					, fg_TempCopy(PrivateKey)
					, fg_TempCopy(Certificate)
					, EDigestType_SHA256
					, fg_TempCopy(TimestampOpts)
					, ESignatureFormat::mc_Manifest
					, fg_Move(Expired)
				)
			;
			auto Result = co_await fSignExpired().f_Wrap();
			DMibAssertTrue(!Result);
			DMibExpect(Result.f_GetExceptionStr().f_Find("must be at or after the certificate's notBefore"), >=, 0);
		}
		{
			DMibTestPath("Timestamp removed");
			SignatureJson.f_RemoveMember("TimestampToken");
			VerifyOpts.m_Flags = EVerifyFlag::mc_RequirePostQuantum;
			auto fVerifyWithoutTimestamp = fg_VerifyFiles(fg_TempCopy(TestFilePath), fg_TempCopy(SignatureJson), fg_TempCopy(TrustedCAs), fg_TempCopy(VerifyOpts));
			auto Result = co_await fVerifyWithoutTimestamp().f_Wrap();
			DMibExpectException(Result.f_Get(), DMibErrorInstance("Post-quantum signature verification failed"));
		}

		co_return {};
	};
}

DMibTestRegister(CSignFiles_Tests, Malterlib::Cryptography);
