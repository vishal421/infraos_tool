"""Production terminal architecture:

    browser (xterm.js) <-> WebSocket <-> TerminalManager <-> AsyncSSH <-> device

This replaces the old command/response CLISession model for
interactive use. It's raw bidirectional byte streaming over a real
PTY -- the remote device's own shell handles line editing, history
recall, and echo, exactly like a real SSH client does. The backend's
job is only to: open the SSH session, keep it alive, shuttle bytes in
both directions without blocking the event loop, and clean up
reliably when the browser disconnects.

A note on RBAC, stated plainly rather than silently dropped: the old
implementation inspected each *complete command string* before
forwarding it and could refuse to send a denied one. Raw PTY
passthrough makes that impossible in the general case -- there are no
discrete "commands" anymore, only a byte stream, and character-level
round-trip is what makes arrow keys/tab-completion/Ctrl+C work like a
real terminal at all. This implementation keeps full command-level
audit logging (every line the user enters is still recorded, tagged
config-vs-read, the same as before), and does a best-effort
line-level check purely to refuse an obviously-config-shaped line on
a read-only session (see TerminalSession._would_be_blocked_by_readonly)
-- but that check is a courtesy, not a security boundary, because by
the time a full line is assembled client-side keystrokes have often
already been echoed back by the remote PTY. If hard, unbypassable
per-command blocking is a real requirement, the correct fix is a
genuinely restricted local account on each device (enforced by the
device's own AAA), not something a terminal proxy can safely fake.
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import AsyncIterator, Optional

import asyncssh

logger = logging.getLogger("infraos.terminal")

IDLE_TIMEOUT_SECONDS = 30 * 60      # close a session nobody's typed into in 30 minutes
MAX_LINE_BUFFER_CHARS = 4096        # cap the audit line buffer so a runaway/binary stream can't grow forever
SSH_KEEPALIVE_INTERVAL_SECONDS = 15
SSH_CONNECT_TIMEOUT_SECONDS = 10


class TerminalError(Exception):
    """Raised for any terminal-session failure that should be shown to
    the browser as a clear message, not a stack trace."""


@dataclass
class TerminalSession:
    session_id: str
    device_id: str
    hostname: str
    admin_user: str
    readonly: bool
    conn: asyncssh.SSHClientConnection
    process: asyncssh.SSHClientProcess
    created_at: float = field(default_factory=time.monotonic)
    last_activity: float = field(default_factory=time.monotonic)
    _line_buffer: str = field(default="", repr=False)
    _closed: bool = field(default=False, repr=False)

    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def write(self, data: str) -> None:
        """Forward raw keystrokes straight to the device's PTY. Not a
        coroutine -- matches AsyncSSH's own SSHWriter.write, which
        buffers synchronously (like asyncio.StreamWriter)."""
        if self._closed:
            return
        if self.readonly and self._would_be_blocked_by_readonly(data):
            raise TerminalError("This session is read-only -- configuration commands aren't permitted here.")
        self.touch()
        self._buffer_for_audit(data)
        self.process.stdin.write(data)

    def _would_be_blocked_by_readonly(self, data: str) -> bool:
        from app.rbac import is_config_command
        if "\r" not in data and "\n" not in data:
            return False
        combined = (self._line_buffer + data).replace("\r\n", "\n").replace("\r", "\n")
        line = combined.split("\n", 1)[0]
        return is_config_command(line)

    def _buffer_for_audit(self, data: str) -> None:
        from app.rbac import is_config_command
        from app.store import store
        self._line_buffer += data
        if len(self._line_buffer) > MAX_LINE_BUFFER_CHARS:
            self._line_buffer = self._line_buffer[-MAX_LINE_BUFFER_CHARS:]
        normalized = self._line_buffer.replace("\r\n", "\n").replace("\r", "\n")
        if "\n" not in normalized:
            self._line_buffer = normalized
            return
        *complete_lines, remainder = normalized.split("\n")
        self._line_buffer = remainder
        for line in complete_lines:
            line = line.strip()
            if line:
                store.record_cli_command(self.device_id, self.admin_user, line, "", is_config=is_config_command(line))

    def resize(self, cols: int, rows: int) -> None:
        if self._closed:
            return
        try:
            self.process.change_terminal_size(cols, rows)
        except Exception as exc:  # noqa: BLE001 -- a resize failing shouldn't kill the session
            logger.warning("resize failed for session %s: %s", self.session_id, exc)

    async def read_output(self) -> AsyncIterator[str]:
        """The read side of the stream -- run as its own task by the
        caller so reading and writing never block each other. Yields
        chunks as they arrive; this is what makes output real-time
        instead of polled."""
        try:
            while not self._closed:
                chunk = await self.process.stdout.read(65536)
                if not chunk:
                    break
                self.touch()
                yield chunk
        except (asyncssh.misc.ConnectionLost, asyncssh.misc.ChannelOpenError, asyncio.CancelledError):
            pass

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.process.terminate()
        except Exception:  # noqa: BLE001 -- best-effort, never block cleanup
            pass
        try:
            self.conn.close()
            await self.conn.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        logger.info("terminal session end session_id=%s device_id=%s user=%s", self.session_id, self.device_id, self.admin_user)

    def is_idle_timed_out(self) -> bool:
        return (time.monotonic() - self.last_activity) > IDLE_TIMEOUT_SECONDS


class TerminalManager:
    """Registry of live terminal sessions -- one per browser tab. Owns
    creation, idle-timeout sweeping, and guaranteed cleanup so a
    dropped browser tab can never leak an SSH connection."""

    def __init__(self) -> None:
        self._sessions: dict[str, TerminalSession] = {}

    async def open_session(self, *, device_id: str, host: str, port: int, username: str, password: str,
                            hostname: str, admin_user: str, readonly: bool,
                            cols: int = 80, rows: int = 24) -> TerminalSession:
        logger.info("terminal session start device_id=%s host=%s:%s user=%s readonly=%s", device_id, host, port, admin_user, readonly)
        try:
            conn = await asyncssh.connect(
                host, port=port, username=username, password=password,
                # Devices in a mixed fleet rarely have known_hosts entries
                # pre-provisioned, and there's no practical TOFU story for
                # a platform onboarding devices programmatically -- same
                # trust model the existing Paramiko-based drivers use
                # (AutoAddPolicy).
                known_hosts=None,
                keepalive_interval=SSH_KEEPALIVE_INTERVAL_SECONDS, keepalive_count_max=3,
                connect_timeout=SSH_CONNECT_TIMEOUT_SECONDS,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("terminal connect failed device_id=%s host=%s:%s: %s", device_id, host, port, exc)
            raise TerminalError(f"SSH connection to {host}:{port} failed: {exc}") from exc

        try:
            process = await conn.create_process(
                term_type="xterm-256color", term_size=(cols, rows),
                encoding="utf-8", errors="replace",
            )
        except Exception as exc:  # noqa: BLE001
            conn.close()
            logger.warning("terminal shell start failed device_id=%s host=%s:%s: %s", device_id, host, port, exc)
            raise TerminalError(f"Could not start an interactive shell: {exc}") from exc

        session = TerminalSession(
            session_id=str(uuid.uuid4()), device_id=device_id, hostname=hostname,
            admin_user=admin_user, readonly=readonly, conn=conn, process=process,
        )
        self._sessions[session.session_id] = session
        return session

    def get(self, session_id: str) -> Optional[TerminalSession]:
        return self._sessions.get(session_id)

    async def close_session(self, session_id: str) -> None:
        session = self._sessions.pop(session_id, None)
        if session:
            await session.close()

    async def sweep_idle_sessions(self) -> None:
        for session_id in [sid for sid, s in self._sessions.items() if s.is_idle_timed_out()]:
            logger.info("terminal session idle-timeout session_id=%s", session_id)
            await self.close_session(session_id)

    def active_count(self) -> int:
        return len(self._sessions)


terminal_manager = TerminalManager()
