"""Browser-based full CLI access, proxied through the backend so the
admin never sees raw device credentials directly.

Architecture: browser (xterm.js) <-> this WebSocket <-> TerminalManager
<-> AsyncSSH <-> device. See app/terminal_manager.py for the session
implementation and the RBAC design note (why per-command blocking
isn't compatible with real interactive PTY passthrough, and what this
does instead).

Message protocol (JSON over the WebSocket, not raw bytes) so control
messages (resize, ping) can share the channel with terminal data
without ambiguity:

  Client -> server:
    {"type": "input", "data": "<keystrokes>"}
    {"type": "resize", "cols": N, "rows": N}
    {"type": "ping"}

  Server -> client:
    {"type": "ready", "session_id": "...", "readonly": bool, "hostname": "..."}
    {"type": "output", "data": "<raw PTY output>"}
    {"type": "error", "message": "..."}
    {"type": "closed", "reason": "..."}
    {"type": "pong"}
"""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException
from pydantic import BaseModel

from app.store import store
from app.vault import vault
from app.rbac import READ_ONLY_ROLES, CONFIG_MODE_ENTRY, SAVE_CONFIG_COMMAND
from app.terminal_manager import terminal_manager, TerminalError

router = APIRouter(prefix="/cli", tags=["cli"])
logger = logging.getLogger("infraos.terminal.ws")


@router.websocket("/ws/{device_id}")
async def cli_websocket(
    websocket: WebSocket,
    device_id: str,
    admin_user: str = "unknown",
    role: str = "read_only_auditor",
    cols: int = 80,
    rows: int = 24,
):
    device = store.get_device(device_id)
    if not device:
        await websocket.close(code=4404)
        return

    await websocket.accept()

    try:
        credential = vault.retrieve(device.credential_ref)
        session = await terminal_manager.open_session(
            device_id=device_id, host=device.mgmt_ip, port=device.ssh_port,
            username=credential["username"], password=credential["password"],
            hostname=device.hostname, admin_user=admin_user,
            readonly=role in READ_ONLY_ROLES, cols=cols, rows=rows,
        )
    except TerminalError as exc:
        await websocket.send_json({"type": "error", "message": str(exc)})
        await websocket.close(code=1011)
        return
    except Exception as exc:  # noqa: BLE001 -- never let an unexpected failure kill the socket silently
        logger.exception("unexpected error opening terminal session for %s", device_id)
        await websocket.send_json({"type": "error", "message": f"Could not open session: {exc}"})
        await websocket.close(code=1011)
        return

    await websocket.send_json({
        "type": "ready", "session_id": session.session_id,
        "readonly": session.readonly, "hostname": device.hostname,
    })

    async def pump_output():
        """Continuously reads from the SSH channel and streams to the
        browser -- runs the whole time the session is open, not just
        while a 'command' is pending, so nothing the device sends is
        ever silently dropped."""
        try:
            async for chunk in session.read_output():
                await websocket.send_json({"type": "output", "data": chunk})
        except (WebSocketDisconnect, asyncio.CancelledError):
            pass
        except Exception as exc:  # noqa: BLE001
            logger.warning("output pump error for session %s: %s", session.session_id, exc)

    reader_task = asyncio.create_task(pump_output())

    try:
        while True:
            msg = await websocket.receive_json()
            msg_type = msg.get("type")

            if msg_type == "input":
                try:
                    session.write(msg.get("data", ""))
                except TerminalError as exc:
                    await websocket.send_json({"type": "error", "message": str(exc)})
            elif msg_type == "resize":
                cols_v, rows_v = msg.get("cols"), msg.get("rows")
                if isinstance(cols_v, int) and isinstance(rows_v, int):
                    session.resize(cols_v, rows_v)
            elif msg_type == "ping":
                await websocket.send_json({"type": "pong"})
            # Unknown message types are ignored rather than treated as
            # fatal -- a forward-compatible frontend shouldn't be able
            # to kill someone's session with a typo.
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        logger.warning("terminal websocket error for session %s: %s", session.session_id, exc)
    finally:
        reader_task.cancel()
        try:
            await reader_task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
        await terminal_manager.close_session(session.session_id)


@router.get("/transcript/{device_id}")
def get_transcript(device_id: str):
    """Audit trail for a device's CLI sessions -- every line entered,
    who ran it, and whether it was a configuration change, with a
    timestamp. Output is empty for lines captured from the new
    streaming terminal (there's no discrete 'response' to a keystroke
    the way there was for the old one-shot command model) -- the
    command itself and its config/read classification are still
    fully recorded."""
    if not store.get_device(device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    return store.get_cli_transcript(device_id)


@router.get("/audit")
def search_audit(device_id: str | None = None, admin_user: str | None = None, config_only: bool = False, limit: int = 200):
    """Cross-device audit search -- the CLI transcript viewer's data
    source. Unlike /transcript/{device_id}, this isn't scoped to one
    device, so it's what backs an 'all config changes this week'
    or 'everything this admin ran' view."""
    return store.search_cli_transcripts(device_id=device_id, admin_user=admin_user, config_only=config_only, limit=limit)


class QuickCommandsResponse(BaseModel):
    enter_config_mode: str | None
    save_config: str | None


@router.get("/quick-commands/{device_id}", response_model=QuickCommandsResponse)
def get_quick_commands(device_id: str):
    """The right 'enter config mode' and 'save/commit' command for this
    device's vendor -- surfaced as quick-action buttons in the CLI tab
    so the admin doesn't have to remember that PAN-OS uses `commit`,
    Cisco uses `write memory`, and so on."""
    device = store.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    vendor_key = device.vendor.value
    return QuickCommandsResponse(
        enter_config_mode=CONFIG_MODE_ENTRY.get(vendor_key),
        save_config=SAVE_CONFIG_COMMAND.get(vendor_key),
    )


@router.get("/active-sessions")
def active_sessions_count():
    """Lightweight ops visibility -- how many terminal sessions are
    currently open across the whole platform."""
    return {"active_sessions": terminal_manager.active_count()}
