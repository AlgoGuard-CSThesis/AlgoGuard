"""Throwaway pytest plugin: makes the outbox's background writer slow, like a slow CI disk.

Used only to reproduce the CI failure of test_concurrent_bearer_requests_never_swap_identities.
"""
import time

import cloud_outbox

_original = cloud_outbox.Outbox._persist


def _slow_persist(self, items):
    time.sleep(1.5)
    return _original(self, items)


cloud_outbox.Outbox._persist = _slow_persist
