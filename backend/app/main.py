from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import devices, health, logs, diagnostics, troubleshooting, network_diagram, topology, cli, identities, alarms, licenses, sessions, traffic_analytics, config_backups, reports, settings, flow_records
from app.scheduler import start_scheduler

logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="InfraOS API",
    description="Phase 1+2: Palo Alto + Fortigate firewalls, Cisco IOS "
                 "router + switch. Health monitoring, log search, full "
                 "switch->router->firewall diagnostics, basic topology, "
                 "and full CLI access.",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten before anything beyond local dev
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(devices.router)
app.include_router(health.router)
app.include_router(logs.router)
app.include_router(diagnostics.router)
app.include_router(troubleshooting.router)
app.include_router(network_diagram.router)
app.include_router(topology.router)
app.include_router(cli.router)
app.include_router(identities.router)
app.include_router(alarms.router)
app.include_router(licenses.router)
app.include_router(sessions.router)
app.include_router(traffic_analytics.router)
app.include_router(config_backups.router)
app.include_router(reports.router)
app.include_router(settings.router)
app.include_router(flow_records.router)


@app.on_event("startup")
def _startup():
    start_scheduler()


@app.on_event("startup")
async def _start_terminal_idle_sweep():
    import asyncio
    from app.terminal_manager import terminal_manager

    async def _loop():
        while True:
            await asyncio.sleep(60)
            await terminal_manager.sweep_idle_sessions()

    asyncio.create_task(_loop())


@app.on_event("startup")
async def _start_flow_collectors():
    import asyncio
    from app.flow_collector import start_flow_collectors, cleanup_old_flow_records

    try:
        await start_flow_collectors()
    except OSError as exc:
        # Most likely the port's already in use by something else in
        # this environment -- log it clearly rather than silently
        # having no flow data and no explanation why.
        import logging
        logging.getLogger("infraos.flow_collector").error(
            "could not start flow collectors: %s -- flow-based session data will be unavailable", exc,
        )
        return

    async def _cleanup_loop():
        while True:
            await asyncio.sleep(300)
            cleanup_old_flow_records()

    asyncio.create_task(_cleanup_loop())


@app.on_event("startup")
async def _start_trap_receiver():
    from app.trap_receiver import start_trap_receiver

    try:
        await start_trap_receiver()
    except OSError as exc:
        import logging
        logging.getLogger("infraos.trap_receiver").error(
            "could not start SNMP trap receiver: %s -- trap-based alarms will be unavailable", exc,
        )


@app.get("/")
def root():
    return {
        "service": "InfraOS API", "phase": 2,
        "vendors": ["paloalto", "fortigate", "cisco_ios", "arista_eos", "juniper_junos", "extreme_exos"],
    }
