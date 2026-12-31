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

#include "module_state.h"

#include <algorithm>

CModuleState::CModuleState():
m_open(false),
m_exclusive(false),
m_running(0),
m_slotWaits(0),
m_blocked(0)
{
}

template <class Condition>
void CModuleState::Wait(std::unique_lock<std::mutex> &lock, Condition condition)
{
	m_blocked++;
	m_cond.wait(lock, condition);
	m_blocked--;
}

bool CModuleState::IsBusy(CK_SESSION_HANDLE hSession) const
{
	return std::find(m_busySessions.begin(), m_busySessions.end(), hSession)
		!= m_busySessions.end();
}

void CModuleState::Open()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_open = true;
}

void CModuleState::Close()
{
	std::unique_lock<std::mutex> lock(m_mutex);
	m_open = false;
	// the calls waiting for a session are refused now
	m_cond.notify_all();
	Wait(lock, [this] { return !m_running && !m_exclusive; });
}

bool CModuleState::IsWaitingForSlot()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	return m_slotWaits != 0;
}

bool CModuleState::BeginCall()
{
	std::unique_lock<std::mutex> lock(m_mutex);
	if (m_exclusive)
		Wait(lock, [this] { return !m_exclusive; });
	if (!m_open)
		return false;
	m_running++;
	return true;
}

void CModuleState::EndCall()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_running--;
	if (m_blocked)
		m_cond.notify_all();
}

bool CModuleState::BeginSessionCall(CK_SESSION_HANDLE hSession)
{
	std::unique_lock<std::mutex> lock(m_mutex);
	if (m_exclusive || IsBusy(hSession))
		Wait(lock, [this, hSession] {
			return !m_open || (!m_exclusive && !IsBusy(hSession));
		});
	if (!m_open)
		return false;
	m_busySessions.push_back(hSession);
	m_running++;
	return true;
}

void CModuleState::EndSessionCall(CK_SESSION_HANDLE hSession)
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_busySessions.erase(std::find(m_busySessions.begin(),
		m_busySessions.end(), hSession));
	m_running--;
	if (m_blocked)
		m_cond.notify_all();
}

bool CModuleState::BeginExclusiveCall()
{
	std::unique_lock<std::mutex> lock(m_mutex);
	Wait(lock, [this] { return !m_exclusive; });
	if (!m_open)
		return false;
	// set first, so that new calls cannot delay this one forever
	m_exclusive = true;
	Wait(lock, [this] { return !m_running; });
	return true;
}

void CModuleState::EndExclusiveCall()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_exclusive = false;
	if (m_blocked)
		m_cond.notify_all();
}

bool CModuleState::BeginSlotWait()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	if (!m_open)
		return false;
	m_slotWaits++;
	return true;
}

void CModuleState::EndSlotWait()
{
	std::lock_guard<std::mutex> lock(m_mutex);
	m_slotWaits--;
}

CCallGuard::CCallGuard(const std::shared_ptr<CModuleState> &state, Kind kind):
m_state(state),
m_kind(kind),
m_hSession(0),
m_entered(false)
{
	switch (m_kind)
	{
		case EXCLUSIVE_CALL:
			m_entered = m_state->BeginExclusiveCall();
			break;
		case SLOT_WAIT:
			m_entered = m_state->BeginSlotWait();
			break;
		default:
			m_kind = CALL;
			m_entered = m_state->BeginCall();
	}
}

CCallGuard::CCallGuard(const std::shared_ptr<CModuleState> &state,
	CK_SESSION_HANDLE hSession):
m_state(state),
m_kind(SESSION_CALL),
m_hSession(hSession),
m_entered(m_state->BeginSessionCall(hSession))
{
}

CCallGuard::~CCallGuard()
{
	if (!m_entered)
		return;

	switch (m_kind)
	{
		case CALL:
			m_state->EndCall();
			break;
		case SESSION_CALL:
			m_state->EndSessionCall(m_hSession);
			break;
		case EXCLUSIVE_CALL:
			m_state->EndExclusiveCall();
			break;
		case SLOT_WAIT:
			m_state->EndSlotWait();
			break;
	}
}
