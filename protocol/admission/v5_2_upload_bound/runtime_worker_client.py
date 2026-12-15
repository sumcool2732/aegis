from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from labcore.paths import PROJECT_ROOT
from labcore.toolchain import resolve_command


WORKER = Path(__file__).resolve().parent / "scripts" / "admission_runtime_worker.cjs"


class RuntimeWorkerError(RuntimeError):
    pass


class AdmissionRuntimeWorkerClient:
    """Single-process NDJSON client for the Phase 3.5 Node runtime."""

    def __init__(self, *, timeout_seconds: float = 30.0, worker_path: Path = WORKER) -> None:
        self.timeout_seconds = timeout_seconds
        self.worker_path = worker_path
        self._responses: queue.Queue[bytes | None] = queue.Queue()
        self._stderr: deque[str] = deque(maxlen=200)
        self._request_lock = threading.Lock()
        self._request_id = 0
        self._closed = False
        self._stats: dict[str, Any] = {
            "node_worker_process_starts": 0,
            "requests_sent": 0,
            "bytes_sent": 0,
            "bytes_received": 0,
            "total_ipc_ns": 0,
            "ipc_samples_ns": [],
            "json_encode_samples_ns": [],
            "json_decode_samples_ns": [],
            "pipe_write_samples_ns": [],
            "worker_cold_start_ns": 0,
        }

        started = time.perf_counter_ns()
        command = resolve_command(["node", str(worker_path)])
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self._process = subprocess.Popen(
            command,
            cwd=PROJECT_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            creationflags=creationflags,
        )
        self._stats["node_worker_process_starts"] = 1
        self._stdout_thread = threading.Thread(target=self._read_stdout, name="admission-worker-stdout", daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, name="admission-worker-stderr", daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        health = self.request("health", {})
        self._stats["worker_cold_start_ns"] = time.perf_counter_ns() - started
        self.health = health["result"]

    def _read_stdout(self) -> None:
        assert self._process.stdout is not None
        try:
            for line in iter(self._process.stdout.readline, b""):
                self._responses.put(line)
        finally:
            self._responses.put(None)

    def _read_stderr(self) -> None:
        assert self._process.stderr is not None
        for line in iter(self._process.stderr.readline, b""):
            self._stderr.append(line.decode("utf-8", errors="replace").rstrip())

    def _diagnostic(self) -> str:
        stderr = "\n".join(self._stderr)
        return f"worker exit={self._process.poll()}, stderr={stderr or '<empty>'}"

    def request(self, operation: str, payload: dict[str, Any], *, timeout_seconds: float | None = None) -> dict[str, Any]:
        if self._closed:
            raise RuntimeWorkerError("worker client is closed")
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        with self._request_lock:
            self._request_id += 1
            request_id = self._request_id
            request = {"request_id": request_id, "operation": operation, "payload": payload}
            encode_started = time.perf_counter_ns()
            encoded = (json.dumps(request, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
            encode_ns = time.perf_counter_ns() - encode_started
            if self._process.poll() is not None:
                raise RuntimeWorkerError(f"worker exited before request: {self._diagnostic()}")
            assert self._process.stdin is not None
            ipc_started = time.perf_counter_ns()
            write_started = time.perf_counter_ns()
            try:
                self._process.stdin.write(encoded)
                self._process.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                raise RuntimeWorkerError(f"worker pipe write failed: {self._diagnostic()}") from exc
            write_ns = time.perf_counter_ns() - write_started
            try:
                line = self._responses.get(timeout=timeout)
            except queue.Empty as exc:
                raise RuntimeWorkerError(f"worker request timed out after {timeout}s: {self._diagnostic()}") from exc
            ipc_ns = time.perf_counter_ns() - ipc_started
            if line is None:
                raise RuntimeWorkerError(f"worker exited without a response: {self._diagnostic()}")
            decode_started = time.perf_counter_ns()
            try:
                response = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RuntimeWorkerError(f"worker emitted invalid NDJSON: {line[:500]!r}") from exc
            decode_ns = time.perf_counter_ns() - decode_started
            if response.get("request_id") != request_id:
                raise RuntimeWorkerError(
                    f"worker response request_id mismatch: expected {request_id}, got {response.get('request_id')}"
                )
            self._stats["requests_sent"] += 1
            self._stats["bytes_sent"] += len(encoded)
            self._stats["bytes_received"] += len(line)
            self._stats["total_ipc_ns"] += ipc_ns
            self._stats["ipc_samples_ns"].append(ipc_ns)
            self._stats["json_encode_samples_ns"].append(encode_ns)
            self._stats["json_decode_samples_ns"].append(decode_ns)
            self._stats["pipe_write_samples_ns"].append(write_ns)
            response["client_timings_ns"] = {
                "json_encode_ns": encode_ns,
                "pipe_round_trip_ns": ipc_ns,
                "pipe_write_ns": write_ns,
                "json_decode_ns": decode_ns,
            }
            if not response.get("ok"):
                error = response.get("error") or {}
                raise RuntimeWorkerError(f"worker {operation} failed: {error.get('name', 'Error')}: {error.get('message', 'unknown error')}")
            return response

    def stats(self) -> dict[str, Any]:
        result = dict(self._stats)
        result["mean_ipc_ns"] = (
            result["total_ipc_ns"] / result["requests_sent"] if result["requests_sent"] else 0.0
        )
        result["worker_pid"] = self._process.pid
        return result

    def close(self) -> None:
        if self._closed:
            return
        try:
            if self._process.poll() is None:
                self.request("shutdown", {}, timeout_seconds=min(5.0, self.timeout_seconds))
                self._process.wait(timeout=5.0)
        except Exception:
            if self._process.poll() is None:
                self._process.terminate()
                try:
                    self._process.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._process.kill()
            raise
        finally:
            self._closed = True
            for stream in (self._process.stdin, self._process.stdout, self._process.stderr):
                if stream is not None:
                    stream.close()

    def __enter__(self) -> "AdmissionRuntimeWorkerClient":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

