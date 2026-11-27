"""Live-capture inference in a separate process (DEF-17).

CPython runs one thread at a time. A Stacking prediction keeps the interpreter for 60-140 ms,
and while it does, the capture and flow-tracking threads wait, so flows finish late and verdicts
arrive late (p95 513-914 ms at 80-260 packets/s, 2026-10-26). A live session therefore scores
flows in a child process: the monitor only waits for the answer, which frees the interpreter for
the capture threads (p95 336-379 ms in the same conditions).

The child is this module run as ``python -m services.inference_worker``, not ``multiprocessing``,
whose Windows start method would re-run the application's start-up script. It talks over its
own stdin/stdout pipes (`services.process_pipe`), which only the two processes can read. The
pipeline it receives is the one the monitor already loaded and verified.
"""

import subprocess
import sys
import threading
from pathlib import Path
from typing import cast

from services.process_pipe import PIPE_ERRORS
from services.process_pipe import receive as _receive
from services.process_pipe import send as _send

ROOT = Path(__file__).resolve().parents[1]
START_TIMEOUT_SECONDS = 60.0


class InferenceWorkerError(RuntimeError):
    """The inference process could not start or stopped answering."""


class InferenceWorker:
    """One child process that scores batches of flow rows with a given pipeline.

    ``types`` is the model's attack-type part (release 0.7) or ``None``.
    """

    def __init__(self, pipeline, feature_columns, types=None):
        self._lock = threading.Lock()
        self._closed = False
        self._process = subprocess.Popen(
            [sys.executable, "-m", "services.inference_worker"],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        timer = threading.Timer(START_TIMEOUT_SECONDS, self._process.kill)
        timer.start()
        try:
            _send(self._process.stdin, (pipeline, list(feature_columns), types))
            ready = _receive(self._process.stdout)
        except PIPE_ERRORS as error:
            self.close()
            raise InferenceWorkerError(f"The inference process did not start: {error}") from None
        finally:
            timer.cancel()
        if ready != "ready":
            self.close()
            raise InferenceWorkerError(f"The inference process did not start: {ready}")

    def score(self, rows):
        """Same result as ``scoring_service.score_batch``: verdicts, type fields, model
        milliseconds and the type error."""
        with self._lock:
            if self._closed:
                raise InferenceWorkerError("The inference process is closed.")
            try:
                _send(self._process.stdin, rows)
                reply = _receive(self._process.stdout)
            except PIPE_ERRORS:
                raise InferenceWorkerError("The inference process stopped answering.") from None
        if isinstance(reply, tuple) and len(reply) == 2 and reply[0] == "error":
            raise InferenceWorkerError(f"The inference process failed: {reply[1]}")
        return cast(tuple, reply)  # score_batch's four values

    def close(self):
        if self._closed:
            return
        self._closed = True
        process = self._process
        try:
            if process.stdin is not None:
                _send(process.stdin, None)
            process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            process.kill()
            process.wait(timeout=2)
        finally:
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:  # unsent bytes to a process that has gone
                        pass


class LiveScorer:
    """Score in the inference process; fall back to this process if it is unavailable.

    The fallback keeps a session classifying: verdicts are only slower under load.
    ``fallback_reason`` says why, for the session log.
    """

    def __init__(self, pipeline, feature_columns, score_here, types=None):
        self.pipeline = pipeline
        self.feature_columns = feature_columns
        self.types = types
        self._score_here = score_here
        self.worker = None
        self.fallback_reason = None
        try:
            self.worker = InferenceWorker(pipeline, feature_columns, types)
        except InferenceWorkerError as error:
            self.fallback_reason = str(error)

    def score(self, rows):
        if self.worker is not None:
            try:
                return self.worker.score(rows)
            except InferenceWorkerError as error:
                self.worker.close()
                self.worker = None
                self.fallback_reason = str(error)
        return self._score_here(self.pipeline, rows, self.feature_columns, self.types)

    def close(self):
        if self.worker is not None:
            self.worker.close()
            self.worker = None


def _serve():
    """Child side: receive the pipeline, then answer batches until told to stop."""
    requests, replies = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # nothing else may write into the reply stream
    from services.scoring_service import score_batch

    pipeline, feature_columns, types = _receive(requests)
    _send(replies, "ready")
    while True:
        try:
            rows = _receive(requests)
        except EOFError:
            return
        if rows is None:
            return
        try:
            reply = score_batch(pipeline, rows, feature_columns, types)
        except Exception as error:
            reply = ("error", f"{type(error).__name__}: {error}")
        _send(replies, reply)


if __name__ == "__main__":
    _serve()
