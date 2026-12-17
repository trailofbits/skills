"""Run inside the test container as a unittest driver or a temporary pytest plugin."""

import inspect
import os
import sys
import unittest
from types import FunctionType, MethodType


def _test_method(method, case, name):
    """Return the selected callable and the callbacks its adapter must enter."""
    if isinstance(case, unittest.FunctionTestCase):
        method, name = case._testFunc, None
    elif case is not None:
        name = case._testMethodName
    method = inspect.unwrap(method)
    captured = [cell.cell_contents for cell in method.__closure__ or ()]
    captured.extend(method.__defaults__ or ())
    captured.extend((method.__kwdefaults__ or {}).values())
    functions = (FunctionType, MethodType)
    callbacks = {fn for fn in captured if isinstance(fn, functions)}
    if name is None:
        # FunctionTestCase supplies no independent name. Check both the
        # adapter's return and entry into callbacks it could silently drop.
        lazy = inspect.CO_COROUTINE | inspect.CO_GENERATOR | inspect.CO_ASYNC_GENERATOR
        for key in method.__code__.co_names:
            fn = method.__globals__.get(key)
            if isinstance(fn, functions) and fn.__code__.co_flags & lazy:
                callbacks.add(fn)
        return method, {fn.__code__ for fn in callbacks}

    # Look for the original by its declared name, not a copied __name__.
    originals = [fn for fn in callbacks if fn.__code__.co_name == name]
    if len(originals) > 1:
        return None, set()
    if originals:
        method = inspect.unwrap(originals.pop())
    return (method if method.__code__.co_name == name else None), set()


class Entry:
    """Observe the method itself. A call to its wrapper may only create a coroutine."""

    def __init__(self, method, case, name=None):
        self.entered = False
        self.active = None
        self.watch = None
        if sys.getprofile() is not None:
            return  # Never replace a project's profiler.
        try:
            method, pending = _test_method(method, case, name)
            if method is None:
                return
            code = method.__code__
            dispatch = type(case)._callTestMethod.__code__ if case is not None else None
        except (AttributeError, ValueError):
            return
        if inspect.isgeneratorfunction(method) or inspect.isasyncgenfunction(method):
            return

        def watch(frame, event, arg):
            if frame.f_code is not code:
                if pending and self.active is not None and event == "call":
                    pending.discard(frame.f_code)
                return
            if event == "return" and frame is self.active:
                # An opaque synchronous decorator can hand the runner a lazy
                # object. Its body may never run, even if the runner says OK.
                self.entered = not pending and not (
                    inspect.isawaitable(arg) or inspect.isgenerator(arg) or inspect.isasyncgen(arg)
                )
                self.close()
                return
            if event != "call" or self.active is not None:
                return
            if dispatch is not None:
                # Pytest delegates the entire unittest lifecycle, including setup
                # and cleanup. Only count calls made by this case's dispatcher.
                caller = frame.f_back
                while caller and caller.f_code is not dispatch:
                    caller = caller.f_back
                if not caller or caller.f_locals.get("self") is not case:
                    return
            if code.co_flags & inspect.CO_COROUTINE:
                # Creating a coroutine produces no call event. Suspending one
                # can look like a return, so stop at its first actual entry.
                self.entered = True
                self.close()
            else:
                self.active = frame

        self.watch = watch
        sys.setprofile(watch)

    def close(self):
        self.active = None
        if self.watch and sys.getprofile() is self.watch:
            sys.setprofile(None)


def run_unittest():
    """Keep the CLI parser and exit handling. Discovery may exit before the runner."""
    report = os.path.abspath(sys.argv.pop(1))
    sys.argv[0] = os.path.basename(sys.executable) + " -m unittest"
    if sys.path and sys.path[0] == "":
        sys.path[0] = os.getcwd()

    class Result(unittest.TextTestResult):
        completed = body_failures = unobserved = 0
        skipped_methods = fixture_skips = 0
        current = None

        def startTest(self, test):
            super().startTest(test)
            self.current = test
            self.method_skipped = False
            method = getattr(type(test), getattr(test, "_testMethodName", ""), None)
            self.entry = Entry(method, test)

        def stopTest(self, test):
            self.entry.close()
            self.current = None
            super().stopTest(test)

        def observed(self, test):
            return test is self.current and self.entry.entered

        def finish(self, test):
            if self.observed(test):
                self.completed += 1
            else:
                self.unobserved += 1

        def addSuccess(self, test):
            self.finish(test)
            super().addSuccess(test)

        def addExpectedFailure(self, test, err):
            self.finish(test)
            super().addExpectedFailure(test, err)

        def addUnexpectedSuccess(self, test):
            self.finish(test)
            super().addUnexpectedSuccess(test)

        def addSkip(self, test, reason):
            # Class and module fixtures run outside startTest/stopTest.
            # Several subtests can report skips inside one method.
            if test is self.current:
                # A later tearDown or cleanup error cannot undo a method skip.
                self.entry.entered = False
            if self.current is None:
                self.fixture_skips += 1
            elif not self.method_skipped:
                self.skipped_methods += 1
                self.method_skipped = True
            super().addSkip(test, reason)

        def addError(self, test, err):
            self.body_failures += self.observed(test)
            super().addError(test, err)

        def addFailure(self, test, err):
            self.body_failures += self.observed(test)
            super().addFailure(test, err)

        def addSubTest(self, test, subtest, err):
            # A subtest reports its failure before the synchronous method returns.
            if (
                err is not None
                and test is self.current
                and (self.entry.entered or self.entry.active is not None)
            ):
                self.body_failures += 1
            super().addSubTest(test, subtest, err)

    class Runner(unittest.TextTestRunner):
        resultclass = Result

        def run(self, test):
            result = super().run(test)
            counts = (
                result.testsRun,
                result.completed,
                result.body_failures,
                result.unobserved,
                result.skipped_methods,
                result.fixture_skips,
            )
            try:
                with open(report, "x", encoding="ascii") as stream:
                    stream.write(" ".join(map(str, counts)))
            except OSError:
                pass  # A missing count will leave the run unconfirmed.
            return result

    unittest.main(module=None, testRunner=Runner)


if __name__ == "__main__":
    run_unittest()
else:
    import pytest

    @pytest.hookimpl(hookwrapper=True, trylast=True)
    def pytest_runtest_call(item):
        """Attach evidence to this case's JUnit record, even when the call fails."""
        if not isinstance(item, pytest.Function):
            yield
            return
        case = getattr(item, "instance", None)
        name = item.originalname or item.name.partition("[")[0]
        entry = Entry(item.obj, case if isinstance(case, unittest.TestCase) else None, name)
        try:
            yield
        finally:
            entry.close()
            if entry.entered:
                item.user_properties.append((__name__, "entered"))
