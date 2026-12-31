#!/usr/bin/env python3

"""
#   sign from several threads in parallel
#
# This file is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301 USA.
"""

import time
from concurrent.futures import ThreadPoolExecutor

import PyKCS11

THREADS = 4
SIGNATURES = 500  # per thread

pkcs11 = PyKCS11.PyKCS11Lib()
# define environment variable PYKCS11LIB=YourPKCS11Lib
# try with releaseGil=False to see the difference
pkcs11.load(releaseGil=True)

slot = pkcs11.getSlotList(tokenPresent=True)[0]
session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
# the login is valid for all the sessions of the token
session.login("1234")

pubKey, privKey = session.generateKeyPair(
    [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_MODULUS_BITS, 2048),
        (PyKCS11.CKA_PUBLIC_EXPONENT, (0x01, 0x00, 0x01)),
        (PyKCS11.CKA_VERIFY, PyKCS11.CK_TRUE),
    ],
    [
        (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
        (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
        (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
    ],
)


def sign(name):
    """sign with a session used by this thread only"""
    thread_session = pkcs11.openSession(slot)
    mechanism = PyKCS11.Mechanism(PyKCS11.CKM_SHA256_RSA_PKCS)
    signature = None
    for _ in range(SIGNATURES):
        signature = thread_session.sign(privKey, name, mechanism)
    result = thread_session.verify(pubKey, name, signature, mechanism)
    thread_session.closeSession()
    return result


start = time.perf_counter()
with ThreadPoolExecutor(THREADS) as executor:
    results = list(executor.map(sign, [f"thread {i}" for i in range(THREADS)]))
elapsed = time.perf_counter() - start

print("Verified:", all(results))
print(f"{THREADS * SIGNATURES / elapsed:.0f} signatures per second")

session.logout()
session.closeSession()
