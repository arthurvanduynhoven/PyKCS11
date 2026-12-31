# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

import ctypes
import gc
import os
import subprocess
import sys
import textwrap
import threading
import time
import unittest

from cases import FakeModuleTestCase, TokenTestCase
from fake_pkcs11.build import build_fake_module

from PyKCS11 import PyKCS11

RSA_PUBLIC = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_RSA),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_MODULUS_BITS, 2048),
    (PyKCS11.CKA_PUBLIC_EXPONENT, (0x01, 0x00, 0x01)),
]
RSA_PRIVATE = [
    (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
    (PyKCS11.CKA_KEY_TYPE, PyKCS11.CKK_RSA),
    (PyKCS11.CKA_TOKEN, PyKCS11.CK_FALSE),
    (PyKCS11.CKA_SIGN, PyKCS11.CK_TRUE),
]


def run_threads(targets):
    """run the functions in one thread each, return their exceptions"""
    errors = []

    def run(target):
        try:
            target()
        except Exception as e:  # pylint: disable=broad-exception-caught
            errors.append(e)

    threads = [threading.Thread(target=run, args=(target,)) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return errors


class ThreadsTestCase(FakeModuleTestCase):
    variant = "threads"

    def reset(self, expected=2, timeout_ms=300):
        self.dll.fake_threads_reset(expected, timeout_ms)

    def state(self):
        """
        calls running, highest number of calls running at the same time,
        and if the library was finalized or the sessions closed during a call
        """
        values = [ctypes.c_int() for _ in range(3)]
        self.dll.fake_threads_get(*map(ctypes.byref, values))
        inside, max_inside, interrupted = (value.value for value in values)
        return inside, max_inside, bool(interrupted)

    def start_call(self):
        """start a call that lasts 300 ms, return when it is running"""
        self.reset()
        thread = threading.Thread(target=self.session.generateRandom)
        thread.start()
        while self.state()[0] == 0 and thread.is_alive():
            time.sleep(0.001)
        return thread


class TestGilKept(ThreadsTestCase):
    def test_calls_are_not_parallel(self):
        self.assertFalse(self.pkcs11.releaseGil)
        other = self.pkcs11.openSession(1)
        self.reset()
        errors = run_threads([self.session.generateRandom, other.generateRandom])
        self.assertEqual(errors, [])
        self.assertEqual(self.state(), (0, 1, False))


class TestGilReleased(ThreadsTestCase):
    releaseGil = True

    def test_calls_are_parallel(self):
        self.assertTrue(self.pkcs11.releaseGil)
        other = self.pkcs11.openSession(1)
        # the calls end when both are running: no need to wait the timeout
        self.reset(timeout_ms=10000)
        errors = run_threads([self.session.generateRandom, other.generateRandom])
        self.assertEqual(errors, [])
        self.assertEqual(self.state(), (0, 2, False))

    def test_one_call_at_a_time_per_session(self):
        # another instance and another handle object: still the same session
        lib = PyKCS11.PyKCS11Lib()
        lib.load(self.pkcs11.pkcs11dll_filename)
        same = PyKCS11.LowLevel.CK_SESSION_HANDLE()
        same.assign(self.session.session.value())
        same_session = PyKCS11.Session(lib, same)
        self.reset()
        errors = run_threads([self.session.generateRandom, same_session.generateRandom])
        self.assertEqual(errors, [])
        self.assertEqual(self.state(), (0, 1, False))

    def test_unload_waits_for_the_running_call(self):
        thread = self.start_call()
        self.pkcs11.unload()
        self.assertEqual(self.state(), (0, 1, False))
        thread.join()

        with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
            self.session.generateRandom()
        self.assertEqual(cm.exception.value, PyKCS11.CKR_CRYPTOKI_NOT_INITIALIZED)

        # for tearDown()
        self.pkcs11.load(build_fake_module(self.variant))

    def test_close_all_sessions_waits_for_the_running_call(self):
        thread = self.start_call()
        self.pkcs11.closeAllSessions(1)
        self.assertEqual(self.state(), (0, 1, False))
        thread.join()

    def test_wait_for_slot_event(self):
        # does not block the other calls
        errors = []

        def wait():
            try:
                self.pkcs11.waitForSlotEvent()
            except PyKCS11.PyKCS11Error as e:
                errors.append(e.value)

        thread = threading.Thread(target=wait)
        thread.start()
        self.reset(expected=1)
        self.session.generateRandom()
        self.pkcs11.closeAllSessions(1)
        self.assertTrue(thread.is_alive())

        # unload() ends it
        self.pkcs11.unload()
        thread.join()
        self.assertEqual(errors, [PyKCS11.CKR_CRYPTOKI_NOT_INITIALIZED])
        self.pkcs11.load(build_fake_module(self.variant))


class TestReleaseGilArgument(unittest.TestCase):
    def setUp(self):
        self.path = build_fake_module("threads")
        if self.path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")

    def tearDown(self):
        gc.collect()

    def test_shared_by_the_instances(self):
        for value in (True, False):
            with self.subTest(releaseGil=value):
                lib1 = PyKCS11.PyKCS11Lib()
                self.assertFalse(lib1.releaseGil)
                lib1.load(self.path, releaseGil=value)
                lib2 = PyKCS11.PyKCS11Lib().load(self.path)
                self.assertIs(lib2.releaseGil, value)
                lib3 = PyKCS11.PyKCS11Lib().load(self.path, releaseGil=value)
                self.assertIs(lib3.releaseGil, value)

                other = PyKCS11.PyKCS11Lib()
                with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                    other.load(self.path, releaseGil=not value)
                self.assertEqual(cm.exception.value, -5)
                self.assertIn(self.path, str(cm.exception))
                self.assertFalse(other.releaseGil)

                # the only user can change the value
                lib2.unload()
                lib3.unload()
                lib1.load(self.path, releaseGil=not value)
                self.assertIs(lib1.releaseGil, not value)
                lib1.unload()
                self.assertFalse(lib1.releaseGil)

    def test_already_initialized(self):
        dll = ctypes.CDLL(self.path)
        functions = ctypes.POINTER(PyKCS11FunctionList)()
        dll.C_GetFunctionList(ctypes.byref(functions))
        self.assertEqual(functions.contents.C_Initialize(None), PyKCS11.CKR_OK)
        try:
            lib = PyKCS11.PyKCS11Lib()
            with self.assertRaises(PyKCS11.PyKCS11Error) as cm:
                lib.load(self.path, releaseGil=True)
            self.assertEqual(
                cm.exception.value, PyKCS11.CKR_CRYPTOKI_ALREADY_INITIALIZED
            )
            # accepted, as before, when the GIL is kept
            lib.load(self.path)
            lib.unload()
        finally:
            functions.contents.C_Finalize(None)


class PyKCS11FunctionList(ctypes.Structure):
    """start of CK_FUNCTION_LIST"""

    _fields_ = [
        ("version", ctypes.c_ubyte * 2),
        ("C_Initialize", ctypes.CFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
        ("C_Finalize", ctypes.CFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
    ]


class CrashTestCase(unittest.TestCase):
    """tests that crash the process when they fail"""

    def run_script(self, script, *args):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, sys.path)))
        result = subprocess.run(
            [sys.executable, "-c", textwrap.dedent(script), *args],
            env=env,
            timeout=120,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(b"done", result.stdout)


class TestCrashFake(CrashTestCase):
    # one thread is in the library, that nothing else keeps in memory
    script = """
        import sys, threading, time
        from PyKCS11 import PyKCS11

        lib = PyKCS11.PyKCS11Lib()
        lib.load(sys.argv[1], releaseGil=True)
        session = lib.openSession(1)

        def call():
            try:
                getattr(session if sys.argv[2] == "generateRandom" else lib,
                        sys.argv[2])()
            except PyKCS11.PyKCS11Error:
                pass

        daemon = sys.argv[3] == "exit"
        thread = threading.Thread(target=call, daemon=daemon)
        thread.start()
        time.sleep(0.1)
        if not daemon:
            lib.unload()
            thread.join()
        print("done")
    """

    def setUp(self):
        self.path = build_fake_module("threads")
        if self.path is None:
            self.skipTest("the fake PKCS#11 module cannot be built here")

    def test_unload_during_a_call(self):
        for call in ("generateRandom", "waitForSlotEvent"):
            with self.subTest(call=call):
                self.run_script(self.script, self.path, call, "unload")

    def test_exit_during_a_call(self):
        for call in ("generateRandom", "waitForSlotEvent"):
            with self.subTest(call=call):
                self.run_script(self.script, self.path, call, "exit")


class TestCrashToken(CrashTestCase):
    def test_shared_session(self):
        # not a correct use: errors are expected, but not a crash
        self.run_script(f"""
            import threading
            from PyKCS11 import PyKCS11

            lib = PyKCS11.PyKCS11Lib()
            lib.load(releaseGil=True)
            slot = lib.getSlotList(tokenPresent=True)[0]
            session = lib.openSession(slot, PyKCS11.CKF_RW_SESSION)
            session.login("1234")
            _, key = session.generateKeyPair({RSA_PUBLIC!r}, {RSA_PRIVATE!r})

            def sign():
                for _ in range(500):
                    try:
                        session.sign(key, b"data")
                    except PyKCS11.PyKCS11Error:
                        pass

            threads = [threading.Thread(target=sign) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            print("done")
        """)


class TestToken(TokenTestCase):
    releaseGil = True

    def test_one_session_per_thread(self):
        _, key = self.session.generateKeyPair(RSA_PUBLIC, RSA_PRIVATE)
        messages = [f"message {i}".encode() for i in range(8)]
        # PKCS#1 v1.5 signatures are always the same
        expected = [bytes(self.session.sign(key, m)) for m in messages]

        def worker(index):
            session = self.pkcs11.openSession(self.slot, PyKCS11.CKF_RW_SESSION)
            for i in range(100):
                n = (index + i) % len(messages)
                signature = bytes(session.sign(key, messages[n]))
                if signature != expected[n]:
                    raise AssertionError("wrong signature")
                if not session.findObjects([(PyKCS11.CKA_CLASS, 3)]):
                    raise AssertionError("private key not found")
            session.closeSession()

        errors = run_threads([lambda i=i: worker(i) for i in range(8)])
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
