//   Copyright (C) 2026 Arthur Van Duynhoven (arthur.vanduynhoven@gmail.com)
//
// This file is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA.

#pragma once

#include <condition_variable>
#include <memory>
#include <mutex>
#include <vector>

#include "opensc/pkcs11.h"

/* State of a loaded PKCS#11 module, shared by all the CPKCS11Lib objects
 * that use the module.
 *
 * It keeps track of the calls running in the module:
 * - only one call at a time uses a given session;
 * - the module is not finalized or unloaded during a call;
 * - no call enters a module that is not loaded (any more).
 *
 * No thread waits for the Python GIL while it holds m_mutex or is counted
 * as running. */
class CModuleState
{
	std::mutex m_mutex;
	std::condition_variable m_cond;
	bool m_open;
	bool m_exclusive;
	unsigned long m_running;	// calls, except C_WaitForSlotEvent
	unsigned long m_slotWaits;	// C_WaitForSlotEvent calls
	unsigned long m_blocked;	// threads waiting on m_cond
	std::vector<CK_SESSION_HANDLE> m_busySessions;

	template <class Condition>
	void Wait(std::unique_lock<std::mutex> &lock, Condition condition);
	bool IsBusy(CK_SESSION_HANDLE hSession) const;

public:
	CModuleState();

	// the module is loaded and initialized: accept calls
	void Open();

	// refuse new calls and wait for the end of the running ones, except
	// C_WaitForSlotEvent: it may block until C_Finalize is called
	void Close();

	bool IsWaitingForSlot();

	// The Begin methods return false if the module is not loaded. The
	// matching End method must be called only when they return true.
	bool BeginCall();
	void EndCall();

	// a call that uses a session: waits until the session is free
	bool BeginSessionCall(CK_SESSION_HANDLE hSession);
	void EndSessionCall(CK_SESSION_HANDLE hSession);

	// a call that must be alone in the module, C_WaitForSlotEvent aside
	bool BeginExclusiveCall();
	void EndExclusiveCall();

	bool BeginSlotWait();
	void EndSlotWait();
};

/* Registers a call in a CModuleState during the life of the object */
class CCallGuard
{
public:
	enum Kind { CALL, SESSION_CALL, EXCLUSIVE_CALL, SLOT_WAIT };

	CCallGuard(const std::shared_ptr<CModuleState> &state, Kind kind);
	CCallGuard(const std::shared_ptr<CModuleState> &state,
		CK_SESSION_HANDLE hSession);
	~CCallGuard();

	// false if the module is not loaded: it must not be called
	bool Entered() const { return m_entered; }

private:
	std::shared_ptr<CModuleState> m_state;
	Kind m_kind;
	CK_SESSION_HANDLE m_hSession;
	bool m_entered;

	CCallGuard(const CCallGuard &);
	CCallGuard &operator=(const CCallGuard &);
};
