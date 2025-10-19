// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include "Malterlib_Cryptography_Hash.h"
#include <Mib/Container/Vector>
#include <Mib/String/String>
#include <Mib/Time/Time>

namespace NMib::NCryptography
{
	struct CTimestampInfo
	{
		int32 m_Version = 0;
		NStr::CStr m_Policy;
		EDigestType m_MessageImprintAlgorithm = EDigestType_SHA256;
		NContainer::CByteVector m_MessageImprint;
		NContainer::CByteVector m_SerialNumber;
		NStr::CStr m_GenTime; // Original GeneralizedTime, including any fractional seconds
		NTime::CTime m_GenTimeUtc;
		bool m_bOrdering = false;
		NContainer::CByteVector m_Nonce;
		bool m_bHasAccuracy = false;
		NTime::CTimeSpan m_Accuracy;
	};

	struct CTimestampVerificationOptions
	{
		bool f_HasNonce() const;
		bool f_HasPolicy() const;
		bool f_HasMinimumTime() const;
		bool f_HasMaximumTime() const;
		bool f_HasAccuracyLimit() const;

		NContainer::TCVector<NContainer::CByteVector> m_TrustedCACertificates;
		NContainer::CByteVector m_ExpectedNonce;
		NStr::CStr m_ExpectedPolicy;
		NTime::CTime m_MinimumGenTime;  // Inclusive when valid
		NTime::CTime m_MaximumGenTime;  // Inclusive when valid
		NTime::CTimeSpan m_MaxAccuracy; // A valid limit requires the token to specify its accuracy.
	};

	CTimestampInfo fg_ParseTimestampToken(NContainer::CByteVector const &_TimestampToken);

	bool fg_VerifyTimestampSignature(NContainer::CByteVector const &_TimestampToken, CTimestampInfo const &_TimestampInfo, CTimestampVerificationOptions const &_Options);

	bool fg_ValidateTimestampImprint(CTimestampInfo const &_TimestampInfo, NContainer::CByteVector const &_ExpectedDigest, EDigestType _ExpectedDigestType);

	auto fg_VerifyTimestamp
		(
			NContainer::CByteVector const &_TimestampToken
			, NContainer::CByteVector const &_ExpectedDigest
			, EDigestType _ExpectedDigestType
			, CTimestampVerificationOptions const &_Options
		)
		-> CTimestampInfo
	;
}

#ifndef DMibPNoShortCuts
using namespace NMib::NCryptography;
#endif
