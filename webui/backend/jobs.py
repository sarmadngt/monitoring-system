"""Background job registry.

Discovery sweeps a whole subnet and OID walks pull thousands of rows; both
take far longer than an HTTP request should. So the API starts them as jobs
and returns immediately with an id, and the UI polls for progress.

Threads, not a task queue: these jobs are I/O-bound (they spend their time
waiting on UDP and subprocesses, which releases the GIL), there is one
operator, and a queue would mean another daemon to run and keep alive. Jobs
are held in memory and lost on restart — deliberate, because a job that was
running when the server died has no meaningful result to resume, and the
durable output it produces is written to webui/data/ as it goes.
"""
import threading
import traceback
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

# Cap on retained finished jobs, so a long-lived server doesn't grow forever.
MAX_JOBS = 50

_JOBS = OrderedDict()
_LOCK = threading.Lock()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Job:
    def __init__(self, kind, label):
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.label = label
        self.status = "running"
        self.progress = 0.0
        self.message = "starting"
        self.result = None
        self.error = None
        self.started_at = _now()
        self.finished_at = None
        self.log = []

    def set(self, progress=None, message=None):
        if progress is not None:
            self.progress = max(0.0, min(1.0, progress))
        if message is not None:
            self.message = message
            self.log.append({"at": _now(), "text": message})
            # Keep the log bounded; a /16 sweep would otherwise be enormous.
            if len(self.log) > 300:
                del self.log[:-300]

    def to_dict(self):
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "status": self.status,
            "progress": round(self.progress, 3),
            "message": self.message,
            "result": self.result,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "log": self.log[-60:],
        }


def start(kind, label, target):
    """Run target(job) on a thread. Returns the Job immediately."""
    job = Job(kind, label)

    def runner():
        try:
            job.result = target(job)
            job.status = "done"
            job.set(1.0, job.message if job.status == "done" else "finished")
        except Exception as exc:  # surfaced to the UI, not swallowed
            job.status = "error"
            job.error = f"{type(exc).__name__}: {exc}"
            job.set(message=f"failed: {job.error}")
            traceback.print_exc()
        finally:
            job.finished_at = _now()

    with _LOCK:
        _JOBS[job.id] = job
        while len(_JOBS) > MAX_JOBS:
            oldest, candidate = next(iter(_JOBS.items()))
            if candidate.status == "running":
                break
            _JOBS.pop(oldest)

    threading.Thread(target=runner, daemon=True, name=f"job-{kind}").start()
    return job


def get(job_id):
    with _LOCK:
        return _JOBS.get(job_id)


def latest(kind=None):
    with _LOCK:
        jobs = [j for j in _JOBS.values() if kind is None or j.kind == kind]
    return jobs[-1] if jobs else None


def listing():
    with _LOCK:
        return [j.to_dict() for j in reversed(_JOBS.values())]
