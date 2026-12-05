"""Ciclo de vida de recursos creados por esta instancia; nunca busca procesos ajenos."""
import contextvars
import socket
import threading
from contextlib import contextmanager

CURRENT = contextvars.ContextVar("inspection", default=None)


class Inspection:
    def __init__(self, seconds=8):
        self.lock = threading.RLock()
        self.sockets = []
        self.cancelled = False
        self.timer = threading.Timer(seconds, self.cancel)
        self.timer.daemon = True

    def attach(self, sock):
        with self.lock:
            self.sockets.append(sock)
            if self.cancelled:
                sock.close()
                raise TimeoutError("Inspección cancelada o plazo total agotado.")

    def cancel(self):
        with self.lock:
            self.cancelled = True
            for sock in self.sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass


def attach(sock):
    session = CURRENT.get()
    if session:
        session.attach(sock)
    return sock


@contextmanager
def inspection(runtime=None):
    session = Inspection()
    if runtime:
        with runtime.lock:
            if runtime.stopping.is_set():
                raise ValueError("La aplicación se está cerrando.")
            runtime.sessions.add(session)
    token = CURRENT.set(session)
    session.timer.start()
    try:
        yield session
    finally:
        session.timer.cancel()
        session.cancel()
        CURRENT.reset(token)
        if runtime:
            with runtime.lock:
                runtime.sessions.discard(session)


class Runtime:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = set()
        self.labs = {}
        self.stopping = threading.Event()

    def stop_labs(self):
        with self.lock:
            labs, self.labs = list(self.labs.values()), {}
        for server in labs:
            server.shutdown()
            server.server_close()

    def stop(self):
        with self.lock:
            self.stopping.set()
            for session in list(self.sessions):
                session.cancel()
        self.stop_labs()

    def describe(self):
        with self.lock:
            return {"closing": self.stopping.is_set(), "active_inspections": len(self.sessions),
                    "owned_laboratories": list(self.labs), "external_processes": "no gestionados"}
